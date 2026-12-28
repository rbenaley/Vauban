//! Who may review a contestation, and claims that change hands.
//!
//! The author of the contested decision never reviews it; a claim left
//! 24 h without a decision goes back to the queue; an administrator may
//! take a claim over; every step (open, claim, decide, take over,
//! release) is audited before it is written, an audit refusal changes
//! nothing, and a write overtaken after its line is corrected.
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

use crate::common::{TestApp, build_test_router, fake_audit, flash_of, test_db};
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

/// An expired claim is audited before it is released: an audit that
/// refuses the line keeps the claim (the next pass tries again).
#[tokio::test]
#[serial]
async fn an_expired_claim_is_kept_when_the_audit_refuses_its_release() {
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
    assert!(released.is_empty());
    let kept = row_of(&mut conn, row.id).await;
    assert_eq!(
        (kept.status.as_str(), kept.claimed_by_id),
        (STATUS_UNDER_REVIEW, Some(away.user.id))
    );
    assert_eq!(asked.lock().unwrap().len(), 1, "the audit was asked");
    // Confirmed on the next pass: released.
    let mut accepting = app.app_state.clone();
    let _log = fake_audit(&mut accepting, true);
    let released = svc::release_expired_claims(&accepting, later)
        .await
        .unwrap();
    assert_eq!(released.len(), 1);
    assert_eq!(row_of(&mut conn, row.id).await.status, STATUS_OPEN);
    test_db::cleanup(&mut conn).await;
}

/// Battle: a claim decided while its release waits for the row is not
/// released (the write names the claim it releases); the release, audited
/// first, is corrected (`expired_not_applied`).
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
    let changes: Vec<serde_json::Value> = asked
        .lock()
        .unwrap()
        .iter()
        .map(|(_, d)| serde_json::from_str(d).unwrap())
        .collect();
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert_eq!(changes[0]["change"], "expired");
    assert_eq!(changes[1]["change"], "expired_not_applied");
    assert_eq!(changes[1]["to_reviewer_id"], away.user.id);
    test_db::cleanup(&mut conn).await;
}

/// Opening, claiming, deciding and taking over a contestation are each
/// confirmed by the audit before they are written: a refusing audit
/// leaves nothing opened, the claim open, the decision unmade, the claim
/// where it was; the person reads that nothing was changed.
#[tokio::test]
#[serial]
async fn attack_no_contestation_step_lands_without_a_confirmed_audit() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_af")).await;
    let mut refusing = app.app_state.clone();
    let refused = fake_audit(&mut refusing, false);

    // Open: refused, no row.
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("b5_afs")).await;
    let (session_uuid, _) = seed_terminated_mcp(&mut conn, subject.user.id, author.user.id).await;
    let session = svc::load_session_by_uuid(&app.app_state, session_uuid)
        .await
        .unwrap();
    let err = svc::open_contestation(&refusing, &session, subject.user.id, "I needed this access")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains(svc::CONTESTATION_AUDIT_REFUSED), "{err}");
    let rows: i64 = access_contestations::table
        .filter(access_contestations::session_uuid.eq(session_uuid))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(rows, 0, "nothing opened unlogged");

    // Claim and decide: refused, the row stays open.
    let (row, _) = contested(app, &mut conn, author.user.id).await;
    let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_afr")).await;
    let err = svc::claim_contestation(&refusing, row.uuid, reviewer.user.id)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains(svc::CONTESTATION_AUDIT_REFUSED), "{err}");
    assert_eq!(row_of(&mut conn, row.id).await.status, STATUS_OPEN);
    assert!(
        svc::uphold_contestation(&refusing, row.uuid, reviewer.user.id, "ok")
            .await
            .is_err()
    );
    let kept = row_of(&mut conn, row.id).await;
    assert_eq!(kept.status, STATUS_OPEN);
    assert!(kept.resolved_by_id.is_none());
    assert_eq!(
        refused.lock().unwrap().len(),
        3,
        "the audit was asked each time"
    );

    // Confirmed: claimed, then decided, each with its line.
    let mut accepting = app.app_state.clone();
    let log = fake_audit(&mut accepting, true);
    svc::claim_contestation(&accepting, row.uuid, reviewer.user.id)
        .await
        .unwrap();
    assert_eq!(row_of(&mut conn, row.id).await.status, STATUS_UNDER_REVIEW);

    // Take over: refused, the claim stays with the reviewer.
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_afa")).await;
    assert!(
        svc::take_over_contestation(&refusing, row.uuid, admin.user.id)
            .await
            .is_err()
    );
    assert_eq!(
        row_of(&mut conn, row.id).await.claimed_by_id,
        Some(reviewer.user.id)
    );

    svc::uphold_contestation(&accepting, row.uuid, reviewer.user.id, "ok")
        .await
        .unwrap();
    let lines = log.lock().unwrap().clone();
    assert!(
        lines
            .iter()
            .any(|(t, d)| *t == AuditEventType::McpContestationClaimChanged
                && d.contains("\"change\":\"claimed\""))
    );
    assert!(
        lines
            .iter()
            .any(|(t, d)| *t == AuditEventType::McpContestationResolved
                && d.contains("\"applied\":true"))
    );
    // A second decision is refused before the audit: nothing more logged.
    let before = log.lock().unwrap().len();
    assert!(
        svc::uphold_contestation(&accepting, row.uuid, reviewer.user.id, "again")
            .await
            .is_err()
    );
    assert_eq!(log.lock().unwrap().len(), before);
    test_db::cleanup(&mut conn).await;
}

/// An audit service that acknowledges each line only when the test says
/// so: `(state, seen, permit)`; each line's details arrive on `seen`, and
/// each `permit` send acknowledges one.
fn gated_audit(
    app: &TestApp,
) -> (
    vauban_web::AppState,
    std::sync::mpsc::Receiver<String>,
    std::sync::mpsc::Sender<()>,
) {
    use shared::messages::Message;
    let mut state = app.app_state.clone();
    let (web_side, audit_side) = shared::ipc::IpcChannel::pair().unwrap();
    let client =
        vauban_web::ipc::AuditClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = std::sync::Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    state.audit_client = Some(client);
    let (seen_tx, seen_rx) = std::sync::mpsc::channel::<String>();
    let (permit_tx, permit_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        while let Ok(msg) = audit_side.recv() {
            if let Message::AuditEvent {
                timestamp, details, ..
            } = msg
            {
                let _ = seen_tx.send(details);
                if permit_rx.recv().is_err() {
                    return;
                }
                let _ = audit_side.send(&Message::AuditAck { timestamp });
            }
        }
    });
    (state, seen_rx, permit_tx)
}

async fn next_line(
    rx: std::sync::mpsc::Receiver<String>,
) -> (serde_json::Value, std::sync::mpsc::Receiver<String>) {
    tokio::task::spawn_blocking(move || {
        let line = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("an audit line");
        (serde_json::from_str(&line).unwrap(), rx)
    })
    .await
    .unwrap()
}

/// Battle: the claim changes while the take-over's audit line waits for
/// its acknowledgement. The take-over is refused and the log says it was
/// not applied, so it never shows a change of claim that did not happen.
#[tokio::test]
#[serial]
async fn battle_a_take_over_overtaken_while_audited_is_logged_as_not_applied() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_tap")).await;
    let (row, _) = contested(app, &mut conn, approver.user.id).await;
    let away = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_taw")).await;
    svc::claim_contestation(&app.app_state, row.uuid, away.user.id)
        .await
        .unwrap();
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_tadm")).await;
    let (state, seen, permit) = gated_audit(app);
    let task = tokio::spawn({
        let state = state.clone();
        async move { svc::take_over_contestation(&state, row.uuid, admin.user.id).await }
    });
    let (first, seen) = next_line(seen).await;
    assert_eq!(first["change"], "taken_over");
    // Meanwhile the claiming reviewer gives the claim back.
    diesel::update(access_contestations::table.filter(access_contestations::id.eq(row.id)))
        .set((
            access_contestations::status.eq(STATUS_OPEN),
            access_contestations::claimed_by_id.eq(None::<i32>),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    permit.send(()).unwrap();
    let (second, _seen) = next_line(seen).await;
    permit.send(()).unwrap();
    let err = task.await.unwrap().unwrap_err().to_string();
    assert!(
        err.contains("Only a contestation another reviewer claimed"),
        "{err}"
    );
    assert_eq!(second["change"], "take_over_not_applied");
    assert_eq!(second["contestation_id"], row.uuid.to_string());
    assert_eq!(row_of(&mut conn, row.id).await.status, STATUS_OPEN);
    test_db::cleanup(&mut conn).await;
}

/// Battle: two reviewers claim at once while their lines wait: one claim
/// lands, the other's announced claim is corrected
/// (`claimed_not_applied`); a decision overtaken the same way is
/// corrected with `applied: false`.
#[tokio::test]
#[serial]
async fn battle_a_claim_and_a_decision_overtaken_while_audited_are_corrected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_cap2")).await;
    let (row, _) = contested(app, &mut conn, approver.user.id).await;
    let late = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_late")).await;
    let first = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_first")).await;
    let (state, seen, permit) = gated_audit(app);
    let task = tokio::spawn({
        let state = state.clone();
        async move { svc::claim_contestation(&state, row.uuid, late.user.id).await }
    });
    let (line, seen) = next_line(seen).await;
    assert_eq!(line["change"], "claimed");
    // Another reviewer's claim lands first.
    svc::claim_contestation(&app.app_state, row.uuid, first.user.id)
        .await
        .unwrap();
    permit.send(()).unwrap();
    let (fix, seen) = next_line(seen).await;
    permit.send(()).unwrap();
    assert!(task.await.unwrap().is_err());
    assert_eq!(fix["change"], "claimed_not_applied");
    assert_eq!(fix["from_reviewer_id"], late.user.id);
    assert_eq!(
        row_of(&mut conn, row.id).await.claimed_by_id,
        Some(first.user.id)
    );

    // The claiming reviewer decides; the row is decided by someone else
    // while its line waits: corrected, nothing overwritten.
    let task = tokio::spawn({
        let state = state.clone();
        async move { svc::uphold_contestation(&state, row.uuid, first.user.id, "ok").await }
    });
    let (line, seen) = next_line(seen).await;
    assert_eq!(line["applied"], true);
    diesel::update(access_contestations::table.filter(access_contestations::id.eq(row.id)))
        .set(
            access_contestations::status
                .eq(vauban_web::models::access_contestation::STATUS_OVERTURNED),
        )
        .execute(&mut conn)
        .await
        .unwrap();
    permit.send(()).unwrap();
    let (fix, _seen) = next_line(seen).await;
    permit.send(()).unwrap();
    assert!(task.await.unwrap().is_err());
    assert_eq!(fix["applied"], false);
    assert_eq!(fix["status"], "upheld");
    assert_eq!(
        row_of(&mut conn, row.id).await.status,
        vauban_web::models::access_contestation::STATUS_OVERTURNED
    );
    test_db::cleanup(&mut conn).await;
}

/// Battle: two openings of one decision while the first one's line waits
/// for its acknowledgement. The other lands first; the waiting one is
/// refused and its announced opening is corrected with `applied: false`.
/// A correction the audit then refuses is only logged: the refusal stands.
#[tokio::test]
#[serial]
async fn battle_an_opening_overtaken_while_audited_is_corrected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_oau")).await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("b5_osub")).await;
    let (session_uuid, _) = seed_terminated_mcp(&mut conn, subject.user.id, author.user.id).await;
    let session = svc::load_session_by_uuid(&app.app_state, session_uuid)
        .await
        .unwrap();
    let (state, seen, permit) = gated_audit(app);
    let task = tokio::spawn({
        let (state, session) = (state.clone(), session.clone());
        async move {
            svc::open_contestation(&state, &session, subject.user.id, "Opened while audited").await
        }
    });
    let (line, seen) = next_line(seen).await;
    assert_eq!(line["applied"], true);
    // The same decision is contested meanwhile, and that opening lands.
    let winner = svc::open_contestation(&app.app_state, &session, subject.user.id, "Lands first")
        .await
        .unwrap();
    permit.send(()).unwrap();
    let (fix, _seen) = next_line(seen).await;
    // The audit never confirms the correction.
    drop(permit);
    let err = task.await.unwrap().unwrap_err().to_string();
    assert!(err.contains("An open contestation already exists"), "{err}");
    assert_eq!(fix["applied"], false);
    assert_eq!(fix["decision_id"], line["decision_id"]);
    let rows: Vec<AccessContestation> = access_contestations::table
        .filter(access_contestations::session_uuid.eq(session_uuid))
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, winner.id);
    test_db::cleanup(&mut conn).await;
}

/// Attack: a user opens more contestations than a page holds after someone
/// else's. The older one still waits on the first page, and every other one
/// is on a page the reviewer can reach; decided ones come last.
#[tokio::test]
#[serial]
async fn attack_no_flood_of_contestations_hides_one_that_waits() {
    use uuid::Uuid;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("fl_author")).await;
    let (victim, _) = contested(app, &mut conn, author.user.id).await;
    let (model, flooder) = contested(app, &mut conn, author.user.id).await;
    let (decided, _) = contested(app, &mut conn, author.user.id).await;
    let now = chrono::Utc::now();
    let set = |id: i64, at: chrono::DateTime<chrono::Utc>| {
        diesel::update(access_contestations::table.filter(access_contestations::id.eq(id)))
            .set(access_contestations::opened_at.eq(at))
    };
    let year = chrono::Duration::days(3_650);
    set(victim.id, now - year).execute(&mut conn).await.unwrap();
    diesel::update(access_contestations::table.filter(access_contestations::id.eq(decided.id)))
        .set((
            access_contestations::status.eq("upheld"),
            access_contestations::resolved_by_id.eq(author.user.id),
            access_contestations::resolved_at.eq(now),
            access_contestations::resolution_note.eq("seen"),
            access_contestations::opened_at.eq(now + year),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let flood: Vec<_> = (0..120)
        .map(|_| {
            (
                access_contestations::uuid.eq(Uuid::new_v4()),
                access_contestations::decision_id.eq(Uuid::new_v4().to_string()),
                access_contestations::session_uuid.eq(model.session_uuid),
                access_contestations::subject_user_id.eq(flooder),
                access_contestations::status.eq(STATUS_OPEN),
                access_contestations::opened_by_id.eq(flooder),
                access_contestations::opened_at.eq(now),
                access_contestations::open_reason.eq("again and again"),
            )
        })
        .collect();
    diesel::insert_into(access_contestations::table)
        .values(flood)
        .execute(&mut conn)
        .await
        .unwrap();

    let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("fl_rev")).await;
    let page = async |query: &str| {
        let answer = app
            .server
            .get(&format!("/sessions/mcp/contestations{query}"))
            .add_header(
                axum::http::header::COOKIE,
                format!("access_token={}", reviewer.token),
            )
            .await;
        assert_eq!(answer.status_code(), 200);
        answer.text()
    };
    let link = |id: Uuid| format!("href=\"/sessions/mcp/contestations/{id}\"");
    let first = page("").await;
    assert!(first.contains(&link(victim.uuid)), "out of sight");
    assert!(!first.contains(&link(decided.uuid)));
    assert!(
        page("?page=not-a-number")
            .await
            .contains(&link(victim.uuid))
    );

    let (_, window) = svc::queue_page(&app.app_state, 1).await.unwrap();
    let mut seen = Vec::new();
    for n in 1..=window.total_pages {
        let (rows, _) = svc::queue_page(&app.app_state, n).await.unwrap();
        seen.extend(rows.into_iter().map(|r| (r.id, r.status)));
    }
    let ids: std::collections::BTreeSet<i64> = seen.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        (ids.len(), seen.len()),
        (window.total_items, window.total_items)
    );
    let waits = |s: &str| s == STATUS_OPEN || s == "under_review";
    let first_decided = seen.iter().position(|(_, s)| !waits(s)).unwrap();
    assert!(seen[first_decided..].iter().all(|(_, s)| !waits(s)));
    assert_eq!(seen[first_decided].0, decided.id, "the latest decided");
    let second = page("?page=2").await;
    assert!(second.contains("?page=1") && second.contains("?page=3"));
    test_db::cleanup(&mut conn).await;
}

/// Attack: a page of another site posts the form of a contestation for a
/// person who may use it, with a token of its own, or without the cookie.
/// No step moves and no line is written; the person's own form works.
#[tokio::test]
#[serial]
async fn attack_a_forged_contestation_form_changes_nothing() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_fga")).await;
    let judge = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_fgj")).await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("b5_fgs")).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = axum_test::TestServer::new(build_test_router(state)).unwrap();
    for step in ["contest", "claim", "uphold", "overturn"] {
        let (path, who, row) = if step == "contest" {
            let (visit, _) = seed_terminated_mcp(&mut conn, subject.user.id, author.user.id).await;
            (format!("/sessions/{visit}/contest"), &subject, None)
        } else {
            let (row, _) = contested(app, &mut conn, author.user.id).await;
            if step != "claim" {
                svc::claim_contestation(&app.app_state, row.uuid, judge.user.id)
                    .await
                    .unwrap();
            }
            let path = format!("/sessions/mcp/contestations/{}/{step}", row.uuid);
            (path, &judge, Some(row_of(&mut conn, row.id).await))
        };
        let csrf = app.generate_csrf_token();
        let whole = format!("access_token={}; __vauban_csrf={csrf}", who.token);
        let bare = format!("access_token={}", who.token);
        let send = |cookie: &str, token: &str| {
            let form = [
                ("csrf_token", token.to_string()),
                ("resolution_note", "the access was justified".to_string()),
                (
                    "open_reason",
                    "I needed this access for the close".to_string(),
                ),
            ];
            server.post(&path).add_header(COOKIE, cookie).form(&form)
        };
        log.lock().unwrap().clear();
        let count = access_contestations::table.count();
        let before: i64 = count.get_result(&mut conn).await.unwrap();
        for (cookie, token) in [(&whole, "forged"), (&whole, ""), (&bare, csrf.as_str())] {
            let said = flash_of(&send(cookie, token).await);
            assert!(said.contains("Invalid CSRF token"), "{step}: {said}");
        }
        if let Some(row) = &row {
            let now = row_of(&mut conn, row.id).await;
            assert_eq!(now.status, row.status, "{step}");
            assert_eq!(now.claimed_by_id, row.claimed_by_id, "{step}");
            assert_eq!(now.resolved_by_id, None, "{step}");
        }
        assert_eq!(count.get_result::<i64>(&mut conn).await.unwrap(), before);
        assert!(log.lock().unwrap().is_empty(), "{step}: a line was written");

        let said = flash_of(&send(&whole, &csrf).await);
        assert!(!said.contains("Invalid CSRF token"), "{step}: {said}");
        assert_eq!(log.lock().unwrap().len(), 1, "{step}: {said}");
    }
    test_db::cleanup(&mut conn).await;
}

/// The reason of a contestation is kept for ever: 10 to 1000 characters, not
/// bytes. Outside, nothing is opened and nothing is said to the audit.
#[tokio::test]
#[serial]
async fn limit_the_reason_of_a_contestation_is_bounded() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_lra")).await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("b5_lrs")).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    for (long, taken) in [(9, false), (1001, false), (10, true), (1000, true)] {
        let (visit, _) = seed_terminated_mcp(&mut conn, subject.user.id, author.user.id).await;
        let visit = svc::load_session_by_uuid(&state, visit).await.unwrap();
        log.lock().unwrap().clear();
        // The spaces around it do not count.
        let reason = format!("  {}  ", "é".repeat(long));
        let opened = svc::open_contestation(&state, &visit, subject.user.id, &reason).await;
        assert_eq!(opened.is_ok(), taken, "{long}");
        if let Err(e) = opened {
            assert!(e.to_string().contains("10..1000"), "{e}");
        }
        assert_eq!(log.lock().unwrap().len(), usize::from(taken), "{long}");
        let rows: i64 = access_contestations::table
            .filter(access_contestations::session_uuid.eq(visit.uuid))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(rows, i64::from(taken), "{long}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a contestation would give back what a deleted account had, or
/// judge a visit of another protocol. Neither is opened.
#[tokio::test]
#[serial]
async fn attack_a_deleted_account_or_another_protocol_is_not_contested() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("b5_nda")).await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("b5_nds")).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    for (reason, protocol, says) in [
        (
            "user_deleted",
            "mcp",
            "Account revocation cannot be overturned",
        ),
        (
            "account_deleted",
            "mcp",
            "Account revocation cannot be overturned",
        ),
        ("mandate_drift", "ssh", "MCP sessions only"),
    ] {
        let (visit, _) = seed_terminated_mcp(&mut conn, subject.user.id, author.user.id).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set((
                proxy_sessions::termination_reason.eq(reason),
                proxy_sessions::session_type.eq(protocol),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let visit = svc::load_session_by_uuid(&state, visit).await.unwrap();
        let why = "I needed this access for the close";
        let refused = svc::open_contestation(&state, &visit, subject.user.id, why).await;
        let said = refused.unwrap_err().to_string();
        assert!(said.contains(says), "{said}");
        let rows: i64 = access_contestations::table
            .filter(access_contestations::session_uuid.eq(visit.uuid))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(rows, 0, "{reason} {protocol}");
    }
    assert!(log.lock().unwrap().is_empty());
    test_db::cleanup(&mut conn).await;
}
