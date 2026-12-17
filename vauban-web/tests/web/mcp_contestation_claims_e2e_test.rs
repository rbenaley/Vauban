//! Who may review a contestation, and claims that change hands.
//!
//! The author of the contested decision never reviews it; a claim left
//! 24 h without a decision goes back to the queue; an administrator may
//! take a claim over; both changes are audited, and an audit refusal
//! changes nothing.
use axum::http::header::COOKIE;
use chrono::Utc;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use shared::messages::AuditEventType;
use vauban_web::models::access_contestation::{
    AccessContestation, STATUS_OPEN, STATUS_UNDER_REVIEW,
};
use vauban_web::schema::{access_contestations, proxy_sessions};
use vauban_web::services::access_contestation as svc;

use crate::common::{TestApp, fake_audit, test_db};
use crate::fixtures::{create_admin_user, create_staff_only_user, create_test_user, unique_name};
use crate::web::mcp_contestation_user_zone_e2e_test::seed_terminated_mcp;

/// A contestation opened by its subject on a visit `author` ended.
pub async fn contested(
    app: &TestApp,
    conn: &mut diesel_async::AsyncPgConnection,
    author: i32,
) -> (AccessContestation, i32) {
    let subject = create_test_user(conn, &app.auth_service, &unique_name("b5_subject")).await;
    let (session_uuid, _) = seed_terminated_mcp(conn, subject.user.id, author).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(session_uuid)))
        .set(proxy_sessions::decision_by_id.eq(Some(author)))
        .execute(conn)
        .await
        .unwrap();
    let session = svc::load_session_by_uuid(&app.app_state, session_uuid)
        .await
        .unwrap();
    let row = svc::open_contestation(
        &app.app_state,
        &session,
        subject.user.id,
        "I needed this access for the close",
    )
    .await
    .unwrap();
    (row, subject.user.id)
}

async fn row_of(conn: &mut diesel_async::AsyncPgConnection, id: i64) -> AccessContestation {
    access_contestations::table
        .filter(access_contestations::id.eq(id))
        .first(conn)
        .await
        .unwrap()
}

/// Attack: the person who made the contested decision cannot claim,
/// resolve or take over its contestation.
#[tokio::test]
#[serial]
async fn attack_the_decision_author_never_reviews_it() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_auth")).await;
    let (row, _) = contested(app, &mut conn, author.user.id).await;

    let claim = svc::claim_contestation(&app.app_state, row.uuid, author.user.id).await;
    let msg = claim.unwrap_err().to_string();
    assert!(msg.contains("a decision you made"), "{msg}");
    let uphold = svc::uphold_contestation(&app.app_state, row.uuid, author.user.id, "ok").await;
    assert!(
        uphold
            .unwrap_err()
            .to_string()
            .contains("a decision you made")
    );
    assert_eq!(row_of(&mut conn, row.id).await.status, STATUS_OPEN);

    let other = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_rev")).await;
    svc::claim_contestation(&app.app_state, row.uuid, other.user.id)
        .await
        .unwrap();
    let take = svc::take_over_contestation(&app.app_state, row.uuid, author.user.id).await;
    assert!(
        take.unwrap_err()
            .to_string()
            .contains("a decision you made")
    );
    assert_eq!(
        row_of(&mut conn, row.id).await.claimed_by_id,
        Some(other.user.id)
    );
    test_db::cleanup(&mut conn).await;
}

/// Attack, through the real cut: an administrator who ends a live visit
/// is recorded as the decision's author and can never review the
/// contestation of it. The grant's approver is excluded too, even with
/// another user recorded as the author (a wrong author can only
/// over-exclude); a third reviewer can claim it.
#[tokio::test]
#[serial]
async fn attack_the_administrator_who_cut_the_visit_never_reviews_it() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_cut")).await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_appr")).await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("b5_subj")).await;
    let (session_uuid, _) = seed_terminated_mcp(&mut conn, subject.user.id, admin.user.id).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(session_uuid)))
        .set((
            proxy_sessions::status.eq("active"),
            proxy_sessions::decision_id.eq(None::<String>),
            proxy_sessions::approved_by_id.eq(Some(approver.user.id)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let live = svc::load_session_by_uuid(&app.app_state, session_uuid)
        .await
        .unwrap();

    vauban_web::services::session_termination::terminate_live_session(
        &app.app_state,
        &live,
        "user_terminated",
        Some(admin.user.id),
    )
    .await
    .unwrap();

    let (decision_id, decided_by): (Option<String>, Option<i32>) = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .select((proxy_sessions::decision_id, proxy_sessions::decision_by_id))
        .first(&mut conn)
        .await
        .unwrap();
    assert!(decision_id.is_some(), "the cut mints a decision");
    assert_eq!(decided_by, Some(admin.user.id), "kept with its author");

    let session = svc::load_session_by_uuid(&app.app_state, session_uuid)
        .await
        .unwrap();
    let row = svc::open_contestation(&app.app_state, &session, subject.user.id, "I needed it")
        .await
        .unwrap();
    let claim = svc::claim_contestation(&app.app_state, row.uuid, admin.user.id).await;
    let msg = claim.unwrap_err().to_string();
    assert!(msg.contains("a decision you made"), "{msg}");
    assert_eq!(
        svc::decision_authors_of(&app.app_state, session_uuid).await,
        vec![admin.user.id, approver.user.id]
    );
    let by_approver = svc::claim_contestation(&app.app_state, row.uuid, approver.user.id).await;
    let msg = by_approver.unwrap_err().to_string();
    assert!(msg.contains("a visit you approved"), "{msg}");
    let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("cut_rev")).await;
    svc::claim_contestation(&app.app_state, row.uuid, reviewer.user.id)
        .await
        .expect("a reviewer who neither cut nor approved the visit");
    test_db::cleanup(&mut conn).await;
}

/// A cut with no recorded author (minted before `decision_by_id`, or
/// automatic) excludes the visit's approver; with neither, nobody.
#[tokio::test]
#[serial]
async fn a_cut_without_author_excludes_the_approver() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("b5_auto")).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_autoa")).await;
    // A decision minted before decision_by_id existed (or automatic):
    // the approver is excluded, as before; never nobody.
    let (session_uuid, _) = seed_terminated_mcp(&mut conn, subject.user.id, admin.user.id).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(session_uuid)))
        .set(proxy_sessions::approved_by_id.eq(Some(admin.user.id)))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        svc::decision_authors_of(&app.app_state, session_uuid).await,
        vec![admin.user.id]
    );
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(session_uuid)))
        .set(proxy_sessions::approved_by_id.eq(None::<i32>))
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(
        svc::decision_authors_of(&app.app_state, session_uuid)
            .await
            .is_empty()
    );
    test_db::cleanup(&mut conn).await;
}

/// A claim older than 24 h goes back to the queue, audited; one younger
/// stays; a released contestation can be claimed by someone else.
#[tokio::test]
#[serial]
async fn an_expired_claim_goes_back_to_the_queue() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_ap")).await;
    let (old, _) = contested(app, &mut conn, approver.user.id).await;
    let (young, _) = contested(app, &mut conn, approver.user.id).await;
    let away = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_away")).await;
    for row in [&old, &young] {
        svc::claim_contestation(&app.app_state, row.uuid, away.user.id)
            .await
            .unwrap();
    }
    let now = Utc::now();
    for (row, hours) in [(&old, 25), (&young, 23)] {
        diesel::update(access_contestations::table.filter(access_contestations::id.eq(row.id)))
            .set(access_contestations::claimed_at.eq(now - chrono::Duration::hours(hours)))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let mut state = app.app_state.clone();
    let audit = fake_audit(&mut state, true);
    let released = vauban_web::handlers::web::release_expired_contestation_claims(&state, now)
        .await
        .unwrap();
    assert_eq!(released, 1);
    let back = row_of(&mut conn, old.id).await;
    assert_eq!(
        (back.status.as_str(), back.claimed_by_id),
        (STATUS_OPEN, None)
    );
    assert_eq!(
        row_of(&mut conn, young.id).await.status,
        STATUS_UNDER_REVIEW
    );
    let lines = audit.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, AuditEventType::McpContestationClaimChanged);
    let details: serde_json::Value = serde_json::from_str(&lines[0].1).unwrap();
    assert_eq!(details["change"], "expired");
    assert_eq!(details["from_reviewer_id"], away.user.id);

    let next = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_next")).await;
    let claimed = svc::claim_contestation(&app.app_state, old.uuid, next.user.id)
        .await
        .unwrap();
    assert_eq!(claimed.claimed_by_id, Some(next.user.id));
    test_db::cleanup(&mut conn).await;
}

/// Battle: once a claim is released, two reviewers claiming at once get
/// one claim between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_two_claims_after_a_release_one_wins() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_bap")).await;
    let (row, _) = contested(app, &mut conn, approver.user.id).await;
    let away = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_baw")).await;
    svc::claim_contestation(&app.app_state, row.uuid, away.user.id)
        .await
        .unwrap();
    let later = Utc::now() + chrono::Duration::hours(25);
    assert_eq!(
        svc::release_expired_claims(&app.app_state, later)
            .await
            .unwrap()
            .len(),
        1
    );
    let a = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_a")).await;
    let b = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_b")).await;
    let claims: Vec<_> = [a.user.id, b.user.id]
        .into_iter()
        .map(|who| {
            let state = app.app_state.clone();
            tokio::spawn(async move { svc::claim_contestation(&state, row.uuid, who).await })
        })
        .collect();
    let mut won = 0;
    for c in claims {
        won += usize::from(c.await.unwrap().is_ok());
    }
    assert_eq!(won, 1);
    test_db::cleanup(&mut conn).await;
}

/// An administrator takes over another reviewer's claim from the page. A
/// user who is not an administrator is refused.
#[tokio::test]
#[serial]
async fn an_administrator_takes_over_a_claim() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_tap")).await;
    let (row, _) = contested(app, &mut conn, approver.user.id).await;
    let away = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_taw")).await;
    svc::claim_contestation(&app.app_state, row.uuid, away.user.id)
        .await
        .unwrap();
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_adm")).await;

    let plain = create_test_user(&mut conn, &app.auth_service, &unique_name("b5_plain")).await;
    let post = |token: String| {
        let csrf = app.generate_csrf_token();
        let cookie = format!("access_token={token}; __vauban_csrf={csrf}");
        app.server
            .post(&format!(
                "/sessions/mcp/contestations/{}/take-over",
                row.uuid
            ))
            .add_header(COOKIE, cookie)
            .form(&[("csrf_token", csrf)])
    };
    let _ = post(plain.token.clone()).await;
    assert_eq!(
        row_of(&mut conn, row.id).await.claimed_by_id,
        Some(away.user.id),
        "not an administrator: refused"
    );
    let r = post(admin.token.clone()).await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    assert_eq!(
        row_of(&mut conn, row.id).await.claimed_by_id,
        Some(admin.user.id)
    );
    // Nothing left to take over: the administrator already holds it.
    assert!(
        svc::take_over_contestation(&app.app_state, row.uuid, admin.user.id)
            .await
            .is_err()
    );
    test_db::cleanup(&mut conn).await;
}

/// The take-over form refuses a supervisor who is not an administrator,
/// a bad CSRF token, a malformed id and an unknown contestation, and the
/// claim stays with its reviewer. Then the administrator, who now holds
/// it, overturns the decision from the page.
#[tokio::test]
#[serial]
async fn the_take_over_form_refuses_and_the_new_reviewer_decides() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_fap")).await;
    let (row, _) = contested(app, &mut conn, approver.user.id).await;
    let away = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_faw")).await;
    svc::claim_contestation(&app.app_state, row.uuid, away.user.id)
        .await
        .unwrap();
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &unique_name("b5_st")).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_fad")).await;

    let post = |token: &str, id: String, csrf_ok: bool, action: &str, note: &str| {
        let csrf = app.generate_csrf_token();
        let sent = if csrf_ok {
            csrf.clone()
        } else {
            "forged".into()
        };
        app.server
            .post(&format!("/sessions/mcp/contestations/{id}/{action}"))
            .add_header(
                COOKIE,
                format!("access_token={token}; __vauban_csrf={csrf}"),
            )
            .form(&[("csrf_token", sent), ("resolution_note", note.to_string())])
    };
    let id = row.uuid.to_string();
    for (token, target, csrf_ok) in [
        (staff.token.as_str(), id.clone(), true),
        (admin.token.as_str(), id.clone(), false),
        (admin.token.as_str(), "not-a-uuid".to_string(), true),
        (admin.token.as_str(), uuid::Uuid::new_v4().to_string(), true),
    ] {
        let r = post(token, target, csrf_ok, "take-over", "").await;
        assert!(matches!(r.status_code().as_u16(), 302 | 303));
        assert_eq!(
            row_of(&mut conn, row.id).await.claimed_by_id,
            Some(away.user.id)
        );
    }
    let r = post(&admin.token, id.clone(), true, "take-over", "").await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    // The cut came from a removed group: overturning gives it back.
    let group = crate::fixtures::create_test_vauban_group(&mut conn, &unique_name("b5-g")).await;
    let group_id: i32 = vauban_web::schema::vauban_groups::table
        .filter(vauban_web::schema::vauban_groups::uuid.eq(group))
        .select(vauban_web::schema::vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(row.session_uuid)))
        .set(proxy_sessions::decision_source_group_id.eq(Some(group_id)))
        .execute(&mut conn)
        .await
        .unwrap();
    let r = post(
        &admin.token,
        id,
        true,
        "overturn",
        "the access was justified",
    )
    .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    let after = row_of(&mut conn, row.id).await;
    assert_eq!(after.status, "overturned", "the new reviewer decided");
    assert_eq!(after.claimed_by_id, Some(admin.user.id));
    test_db::cleanup(&mut conn).await;
}

/// Invariant: contestation signals go to the supervisors' channel and to
/// the two people concerned, never to the channel every user hears.
#[test]
fn contestation_signals_reach_only_supervisors_and_the_people_concerned() {
    let src = include_str!("../../src/handlers/web/access_contestation.rs");
    let prod = src.split("#[cfg(test)]").next().unwrap();
    assert!(!prod.contains("WsChannel::Notifications"));
    let notify = &prod[prod.find("async fn notify_contestation(").unwrap()..];
    let notify = &notify[..notify.find("\n}\n").unwrap()];
    assert!(notify.contains("WsChannel::AdminMcpSupervision"));
    assert!(notify.contains("row.opened_by_id, row.subject_user_id"));
    let sweep = include_str!("../../src/tasks/cleanup.rs");
    assert!(sweep.contains("release_expired_contestation_claims(state, Utc::now())"));
}

/// E2E: a claim through the real router signals the supervisors' channel
/// and the person who opened the contestation; a user without
/// `sessions:supervise` who is neither of the two people concerned hears
/// nothing on their own connection, and is not subscribed to the
/// supervisors' channel.
#[tokio::test]
#[serial]
async fn a_user_without_supervision_rights_receives_no_contestation_signal() {
    use vauban_web::middleware::auth::AuthUser;
    use vauban_web::services::broadcast::WsChannel;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_sap")).await;
    let (row, subject_id) = contested(app, &mut conn, approver.user.id).await;
    let bystander = create_test_user(&mut conn, &app.auth_service, &unique_name("b5_by")).await;
    let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_rev")).await;
    let subject_uuid = svc::user_uuids_of(&app.app_state, &[subject_id]).await[0].clone();

    let conns = &app.app_state.user_connections;
    let (_, mut subject_rx) = conns.register(&subject_uuid, "h-subject".into()).await;
    let bystander_uuid = bystander.user.uuid.to_string();
    let (_, mut bystander_rx) = conns.register(&bystander_uuid, "h-by".into()).await;
    let mut supervisors = app
        .app_state
        .broadcast
        .subscribe(&WsChannel::AdminMcpSupervision)
        .await;

    let csrf = app.generate_csrf_token();
    let r = app
        .server
        .post(&format!("/sessions/mcp/contestations/{}/claim", row.uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={csrf}", reviewer.token),
        )
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    assert_eq!(
        row_of(&mut conn, row.id).await.claimed_by_id,
        Some(reviewer.user.id),
        "the claim happened"
    );
    let id = row.uuid.to_string();
    // The handler sent everything before it answered: no wait needed.
    let mut heard = false;
    while let Ok(m) = supervisors.try_recv() {
        heard |= m.contains(&id) && m.contains("mcp_contestation_claimed");
    }
    assert!(heard, "the supervisors' channel carries the claim");
    let personal = subject_rx.try_recv().expect("the subject is told");
    assert!(personal.contains(&id), "{personal}");
    assert!(
        bystander_rx.try_recv().is_err(),
        "the bystander hears nothing"
    );

    // The supervisors' channel is subscribed only with sessions:supervise.
    let as_principal = |uuid: String, is_staff: bool| AuthUser {
        uuid,
        username: "u".into(),
        mfa_verified: true,
        is_superuser: false,
        is_staff,
    };
    assert!(
        !vauban_web::auth::permissions::check_rbac(
            &app.app_state,
            &as_principal(bystander_uuid.clone(), false),
            "sessions",
            "supervise"
        )
        .await,
        "a plain user does not supervise"
    );
    let ws = include_str!("../../src/handlers/websocket.rs");
    let gate = ws
        .find("let mut mcp_supervision_rx = if supervises")
        .unwrap();
    assert!(ws[..gate].contains("check_rbac(&state, &user, \"sessions\", \"supervise\")"));
    test_db::cleanup(&mut conn).await;
}

/// The cleanup task's own pass releases an expired claim (audited), and
/// a pass with nothing expired releases nothing: the wiring of the
/// sweep, not only the service it calls.
#[tokio::test]
#[serial]
async fn the_cleanup_pass_releases_an_expired_claim() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_cap")).await;
    let (row, _) = contested(app, &mut conn, approver.user.id).await;
    let away = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_caw")).await;
    svc::claim_contestation(&app.app_state, row.uuid, away.user.id)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let audit = fake_audit(&mut state, true);
    // Not expired yet: the pass leaves it.
    vauban_web::tasks::cleanup::run_cleanup_pass(&state, 3600).await;
    assert_eq!(row_of(&mut conn, row.id).await.status, STATUS_UNDER_REVIEW);
    diesel::update(access_contestations::table.filter(access_contestations::id.eq(row.id)))
        .set(access_contestations::claimed_at.eq(Utc::now() - chrono::Duration::hours(25)))
        .execute(&mut conn)
        .await
        .unwrap();
    vauban_web::tasks::cleanup::run_cleanup_pass(&state, 3600).await;
    let back = row_of(&mut conn, row.id).await;
    assert_eq!(
        (back.status.as_str(), back.claimed_by_id),
        (STATUS_OPEN, None)
    );
    assert!(
        audit
            .lock()
            .unwrap()
            .iter()
            .any(|(t, d)| *t == AuditEventType::McpContestationClaimChanged
                && d.contains("\"expired\"")),
        "the release is audited"
    );
    test_db::cleanup(&mut conn).await;
}

/// An expired claim is released, then audited: an audit that refuses the
/// line is logged and does not keep the claim.
#[tokio::test]
#[serial]
async fn an_expired_claim_is_released_even_when_the_audit_refuses_its_line() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_rap")).await;
    let (row, _) = contested(app, &mut conn, approver.user.id).await;
    let away = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_raw")).await;
    svc::claim_contestation(&app.app_state, row.uuid, away.user.id)
        .await
        .unwrap();
    let mut refusing = app.app_state.clone();
    let asked = fake_audit(&mut refusing, false);
    let later = Utc::now() + chrono::Duration::hours(25);
    let released = svc::release_expired_claims(&refusing, later).await.unwrap();
    assert_eq!(released.len(), 1);
    assert_eq!(row_of(&mut conn, row.id).await.status, STATUS_OPEN);
    assert_eq!(asked.lock().unwrap().len(), 1, "the audit was asked");
    test_db::cleanup(&mut conn).await;
}

/// Battle: a claim decided while its release waits for the row is not
/// released (the write names the claim it releases) and nothing is
/// audited for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_claim_decided_while_its_release_waits_is_not_released() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_rr_a")).await;
    let (row, _) = contested(app, &mut conn, author.user.id).await;
    let away = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_rr_w")).await;
    svc::claim_contestation(&app.app_state, row.uuid, away.user.id)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let asked = fake_audit(&mut state, true);
    let later = Utc::now() + chrono::Duration::hours(25);
    let mut hold = crate::common::RowHold::take(app, "access_contestations", row.id).await;
    let decide = async {
        hold.wait_for_waiter("UPDATE \"access_contestations\"")
            .await;
        diesel::update(access_contestations::table.filter(access_contestations::id.eq(row.id)))
            .set(
                access_contestations::status
                    .eq(vauban_web::models::access_contestation::STATUS_UPHELD),
            )
            .execute(hold.conn())
            .await
            .unwrap();
        hold.commit().await;
    };
    let (released, ()) = tokio::join!(svc::release_expired_claims(&state, later), decide);
    assert!(released.unwrap().is_empty(), "nothing released");
    assert_eq!(
        row_of(&mut conn, row.id).await.status,
        vauban_web::models::access_contestation::STATUS_UPHELD
    );
    assert!(asked.lock().unwrap().is_empty(), "nothing audited");
    test_db::cleanup(&mut conn).await;
}
