//! Separation of duties (verification audit, H1): every human cut of an
//! MCP visit keeps its author in `proxy_sessions.decision_by_id`, so that
//! person can never review a contestation of it. These go through the
//! real routes: account deactivation (API and web) and session
//! termination (API).

use axum::http::header::{self, COOKIE};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::json;
use serial_test::serial;
use uuid::Uuid;
use vauban_web::models::asset::AssetType;
use vauban_web::schema::proxy_sessions;

use crate::common::{RowHold, TestApp, flash_of, test_db};
use crate::fixtures::{
    TestUserWithMfa, create_admin_user, create_admin_user_with_mfa, create_real_api_key,
    create_staff_only_user, create_test_asset_group, create_test_asset_in_group_with_type,
    create_test_session_with_uuid, create_test_user, unique_name,
};

/// A live MCP visit of `user`; returns its uuid.
async fn live_visit(conn: &mut diesel_async::AsyncPgConnection, user: i32, owner: i32) -> Uuid {
    let group = create_test_asset_group(conn, &unique_name("cut-authors")).await;
    let asset = create_test_asset_in_group_with_type(
        conn,
        &unique_name("cut-authors-mcp"),
        owner,
        &group,
        AssetType::Mcp,
    )
    .await;
    create_test_session_with_uuid(conn, user, asset, "mcp", "active")
        .await
        .1
}

/// `(status, decision_by_id)` of a visit.
async fn cut_of(conn: &mut diesel_async::AsyncPgConnection, visit: Uuid) -> (String, Option<i32>) {
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select((proxy_sessions::status, proxy_sessions::decision_by_id))
        .first(conn)
        .await
        .unwrap()
}

/// `(decision_removal_by_id, decision_source_group_id)` of a visit: the
/// removal's author and group stamped on it.
async fn stamp_of(
    conn: &mut diesel_async::AsyncPgConnection,
    visit: Uuid,
) -> (Option<i32>, Option<i32>) {
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select((
            proxy_sessions::decision_removal_by_id,
            proxy_sessions::decision_source_group_id,
        ))
        .first(conn)
        .await
        .unwrap()
}

/// `termination_reason` of a visit.
async fn reason_of(conn: &mut diesel_async::AsyncPgConnection, visit: Uuid) -> Option<String> {
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select(proxy_sessions::termination_reason)
        .first(conn)
        .await
        .unwrap()
}

/// Deactivating an account over the API ends its MCP visit, authored by
/// the operator.
#[tokio::test]
#[serial]
async fn an_account_deactivated_over_the_api_names_its_operator() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let op = create_staff_only_user(&mut conn, &app.auth_service, &unique_name("ca_api_op")).await;
    let target = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_api_t")).await;
    let visit = live_visit(&mut conn, target.user.id, op.user.id).await;
    let r = app
        .server
        .put(&format!("/api/v1/accounts/{}", target.user.uuid))
        .add_header(header::AUTHORIZATION, app.api_key_header(&op.api_key))
        .json(&json!({ "is_active": false }))
        .await;
    assert_eq!(r.status_code().as_u16(), 200, "{}", r.text());
    assert_eq!(
        cut_of(&mut conn, visit).await,
        ("terminated".to_string(), Some(op.user.id))
    );
    test_db::cleanup(&mut conn).await;
}

/// Terminating someone's MCP visit over the API names the administrator.
#[tokio::test]
#[serial]
async fn a_visit_terminated_over_the_api_names_its_administrator() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_term_a")).await;
    let owner = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_term_u")).await;
    let visit = live_visit(&mut conn, owner.user.id, admin.user.id).await;
    let r = app
        .server
        .post(&format!("/api/v1/sessions/{visit}/terminate"))
        .add_header(header::AUTHORIZATION, app.api_key_header(&admin.api_key))
        .await;
    assert_eq!(r.status_code().as_u16(), 200, "{}", r.text());
    assert_eq!(
        cut_of(&mut conn, visit).await,
        ("terminated".to_string(), Some(admin.user.id))
    );
    test_db::cleanup(&mut conn).await;
}

/// Deactivating an account from the web page ends its MCP visit, authored
/// by the administrator who saved the form.
#[tokio::test]
#[serial]
async fn an_account_deactivated_on_the_web_names_its_administrator() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_web_a")).await;
    let target = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_web_t")).await;
    let visit = live_visit(&mut conn, target.user.id, admin.user.id).await;
    let csrf = app.generate_csrf_token();
    let r = app
        .server
        .post(&format!("/accounts/users/{}", target.user.uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={csrf}", admin.token),
        )
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("username", target.user.username.as_str()),
            ("email", target.user.email.as_str()),
        ])
        .await;
    assert!(
        matches!(r.status_code().as_u16(), 200 | 302 | 303),
        "{}",
        r.status_code()
    );
    assert_eq!(
        cut_of(&mut conn, visit).await,
        ("terminated".to_string(), Some(admin.user.id))
    );
    test_db::cleanup(&mut conn).await;
}

/// Revoking an API key ends the MCP visits opened with it, authored by
/// the user who revoked it; a visit opened with another key is not cut
/// for the key.
#[tokio::test]
#[serial]
async fn a_visit_cut_by_a_key_revocation_names_who_revoked_it() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let owner = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_key")).await;
    let key = crate::fixtures::create_test_api_key(&mut conn, owner.user.id, "ca key", true).await;
    let (cut, kept) = (
        live_visit(&mut conn, owner.user.id, owner.user.id).await,
        live_visit(&mut conn, owner.user.id, owner.user.id).await,
    );
    for (visit, k) in [(cut, key.to_string()), (kept, Uuid::new_v4().to_string())] {
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set(proxy_sessions::metadata.eq(json!({ "api_key_id": k })))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let csrf = app.generate_csrf_token();
    let r = app
        .server
        .post(&format!("/accounts/apikeys/{key}/revoke"))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={csrf}", owner.token),
        )
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(
        matches!(r.status_code().as_u16(), 200 | 303),
        "{} {}",
        r.status_code(),
        r.text()
    );
    assert_eq!(
        cut_of(&mut conn, cut).await,
        ("terminated".to_string(), Some(owner.user.id))
    );
    // The recheck that follows a revocation may end the other visit for
    // its own reason (no rule grants this asset); the key never does.
    assert_eq!(
        reason_of(&mut conn, cut).await.as_deref(),
        Some("api_key_inactive")
    );
    assert_ne!(
        reason_of(&mut conn, kept).await.as_deref(),
        Some("api_key_inactive")
    );
    test_db::cleanup(&mut conn).await;
}

/// A second cut of a visit already decided (a stale list, a second
/// click) keeps the first decision and its author.
#[tokio::test]
#[serial]
async fn a_second_cut_keeps_the_first_decision_and_its_author() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let first = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_2c_a")).await;
    let second = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_2c_b")).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_2c_u")).await;
    let visit = live_visit(&mut conn, user.user.id, first.user.id).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
        .set((
            proxy_sessions::decision_id.eq(Some("first-decision")),
            proxy_sessions::decision_by_id.eq(Some(first.user.id)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let live =
        vauban_web::services::access_contestation::load_session_by_uuid(&app.app_state, visit)
            .await
            .unwrap();

    vauban_web::services::session_termination::terminate_live_session(
        &app.app_state,
        &live,
        "user_terminated",
        Some(second.user.id),
    )
    .await
    .unwrap();

    let decision: Option<String> = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select(proxy_sessions::decision_id)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(decision.as_deref(), Some("first-decision"));
    assert_eq!(
        cut_of(&mut conn, visit).await,
        ("terminated".to_string(), Some(first.user.id))
    );
    test_db::cleanup(&mut conn).await;
}

/// The author of a cut is read from the actor's uuid; an unknown uuid
/// gives no author (the cut still happens).
#[tokio::test]
#[serial]
async fn an_unknown_actor_gives_no_author() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_unk")).await;
    let state = &app.app_state;
    let known =
        vauban_web::services::session_termination::decided_by(state, &admin.user.uuid.to_string())
            .await;
    assert_eq!(known, Some(admin.user.id));
    let unknown =
        vauban_web::services::session_termination::decided_by(state, &Uuid::new_v4().to_string())
            .await;
    assert_eq!(unknown, None);
    test_db::cleanup(&mut conn).await;
}

/// With recording switched off, a proxy restart still ends a live visit with
/// a decision (no human author: nobody cut it) and keeps its recording: the
/// proxy always records an MCP visit.
#[tokio::test]
#[serial]
async fn a_restart_reap_with_recording_switched_off_decides_and_keeps_the_recording() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let owner = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_rr_o")).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_rr_u")).await;
    let visit = live_visit(&mut conn, user.user.id, owner.user.id).await;
    let mut state = app.app_state.clone();
    state.config.recording.enabled = false;

    vauban_web::services::mcp_recheck::terminate_live_mcp_on_proxy_restart(&state).await;

    let (decision, path): (Option<String>, Option<String>) = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select((proxy_sessions::decision_id, proxy_sessions::recording_path))
        .first(&mut conn)
        .await
        .unwrap();
    assert!(decision.is_some(), "the reap mints a decision");
    assert!(path.is_some(), "no setting hides an MCP recording");
    assert_eq!(
        cut_of(&mut conn, visit).await,
        ("terminated".to_string(), None)
    );
    test_db::cleanup(&mut conn).await;
}

/// With recording switched off, a human cut of a live visit ends it with its
/// decision, its author and its recording.
#[tokio::test]
#[serial]
async fn a_cut_with_recording_switched_off_decides_and_keeps_the_recording() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let owner = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_nr_o")).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_nr_u")).await;
    let visit = live_visit(&mut conn, user.user.id, owner.user.id).await;
    let mut state = app.app_state.clone();
    state.config.recording.enabled = false;
    let live = vauban_web::services::access_contestation::load_session_by_uuid(&state, visit)
        .await
        .unwrap();

    let cut = vauban_web::services::session_termination::terminate_live_session(
        &state,
        &live,
        "user_terminated",
        Some(owner.user.id),
    )
    .await
    .unwrap();

    assert_eq!(cut.status, "terminated");
    assert!(cut.disconnected_at.is_some());
    let (decision, path, recorded): (Option<String>, Option<String>, bool) = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select((
            proxy_sessions::decision_id,
            proxy_sessions::recording_path,
            proxy_sessions::is_recorded,
        ))
        .first(&mut conn)
        .await
        .unwrap();
    assert!(decision.is_some(), "the cut mints a decision");
    assert!(path.is_some(), "no setting hides an MCP recording");
    assert!(recorded, "marked recorded");
    assert_eq!(
        cut_of(&mut conn, visit).await,
        ("terminated".to_string(), Some(owner.user.id))
    );

    // A visit whose row is gone by the cut: "not found", nothing decided.
    let gone = live_visit(&mut conn, user.user.id, owner.user.id).await;
    let live = vauban_web::services::access_contestation::load_session_by_uuid(&state, gone)
        .await
        .unwrap();
    diesel::delete(proxy_sessions::table.filter(proxy_sessions::uuid.eq(gone)))
        .execute(&mut conn)
        .await
        .unwrap();
    let err = vauban_web::services::session_termination::terminate_live_session(
        &state,
        &live,
        "user_terminated",
        Some(owner.user.id),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, vauban_web::error::AppError::NotFound(_)),
        "{err:?}"
    );
    test_db::cleanup(&mut conn).await;
}

/// Removing a member stamps the administrator (as the removal's author)
/// and the group only on the visits that lose their source group: a visit
/// another group of the user still grants is not that removal's cut and
/// gets neither, so a later unrelated cut of it is not pinned on them and
/// its overturn gives no group back.
#[tokio::test]
#[serial]
async fn a_member_removal_stamps_its_author_only_on_visits_it_cuts() {
    use crate::fixtures::{
        add_user_to_vauban_group, create_test_access_rule, create_test_vauban_group,
    };
    use vauban_web::schema::vauban_groups;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("stamp_adm")).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("stamp_usr")).await;
    let removed = create_test_vauban_group(&mut conn, &unique_name("stamp-removed")).await;
    let kept = create_test_vauban_group(&mut conn, &unique_name("stamp-kept")).await;
    add_user_to_vauban_group(&mut conn, user.user.id, &removed).await;
    add_user_to_vauban_group(&mut conn, user.user.id, &kept).await;
    let only_removed = create_test_asset_group(&mut conn, &unique_name("stamp-ag1")).await;
    let both = create_test_asset_group(&mut conn, &unique_name("stamp-ag2")).await;
    create_test_access_rule(&mut conn, &removed, &only_removed, &["mcp"]).await;
    create_test_access_rule(&mut conn, &removed, &both, &["mcp"]).await;
    create_test_access_rule(&mut conn, &kept, &both, &["mcp"]).await;
    async fn visit_on(
        conn: &mut diesel_async::AsyncPgConnection,
        user: i32,
        owner: i32,
        group: &Uuid,
    ) -> Uuid {
        let asset = create_test_asset_in_group_with_type(
            conn,
            &unique_name("stamp-mcp"),
            owner,
            group,
            AssetType::Mcp,
        )
        .await;
        create_test_session_with_uuid(conn, user, asset, "mcp", "active")
            .await
            .1
    }
    let cut = visit_on(&mut conn, user.user.id, admin.user.id, &only_removed).await;
    let kept_visit = visit_on(&mut conn, user.user.id, admin.user.id, &both).await;
    let removed_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(removed))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();

    vauban_web::services::access_decision::stamp_live_mcp_source_group(
        &app.app_state,
        user.user.id,
        removed_id,
        Some(admin.user.id),
    )
    .await;

    assert_eq!(
        stamp_of(&mut conn, cut).await,
        (Some(admin.user.id), Some(removed_id))
    );
    assert_eq!(
        stamp_of(&mut conn, kept_visit).await,
        (None, None),
        "the kept group still grants this visit"
    );
    assert_eq!(cut_of(&mut conn, cut).await.1, None, "nobody cut it yet");
    test_db::cleanup(&mut conn).await;
}

/// A user in two groups (`removed`, `kept`), the removed one granting MCP
/// on the asset of a live MCP visit, the kept one on `kept_assets` (an
/// asset group uuid) and, when `kept_covers_visit`, on the visit's asset
/// too. Returns `(admin, user, removed group
/// id, visit id, visit uuid)`.
async fn removal_setup(
    app: &TestApp,
    conn: &mut diesel_async::AsyncPgConnection,
    tag: &str,
    kept_assets: Option<Uuid>,
    kept_covers_visit: bool,
) -> (i32, i32, i32, i32, Uuid) {
    use crate::fixtures::{
        add_user_to_vauban_group, create_test_access_rule, create_test_vauban_group,
    };
    use vauban_web::schema::vauban_groups;
    let admin =
        create_admin_user(conn, &app.auth_service, &unique_name(&format!("{tag}_adm"))).await;
    let user = create_test_user(conn, &app.auth_service, &unique_name(&format!("{tag}_usr"))).await;
    let removed = create_test_vauban_group(conn, &unique_name(&format!("{tag}-removed"))).await;
    let kept = create_test_vauban_group(conn, &unique_name(&format!("{tag}-kept"))).await;
    add_user_to_vauban_group(conn, user.user.id, &removed).await;
    add_user_to_vauban_group(conn, user.user.id, &kept).await;
    let visit_group = create_test_asset_group(conn, &unique_name(&format!("{tag}-ag"))).await;
    create_test_access_rule(conn, &removed, &visit_group, &["mcp"]).await;
    if let Some(kept_assets) = kept_assets {
        create_test_access_rule(conn, &kept, &kept_assets, &["mcp"]).await;
    }
    if kept_covers_visit {
        create_test_access_rule(conn, &kept, &visit_group, &["mcp"]).await;
    }
    let asset = create_test_asset_in_group_with_type(
        conn,
        &unique_name(&format!("{tag}-mcp")),
        admin.user.id,
        &visit_group,
        AssetType::Mcp,
    )
    .await;
    let (visit_id, visit) =
        create_test_session_with_uuid(conn, user.user.id, asset, "mcp", "active").await;
    let removed_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(removed))
        .select(vauban_groups::id)
        .first(conn)
        .await
        .unwrap();
    (admin.user.id, user.user.id, removed_id, visit_id, visit)
}

/// The user keeps a group whose MCP rule covers « All assets »: the
/// removal takes no visit's source away, so no visit gets its author.
#[tokio::test]
#[serial]
async fn a_member_removal_kept_by_an_all_assets_rule_stamps_no_author() {
    use vauban_web::schema::asset_groups;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let virtual_uuid: Uuid = asset_groups::table
        .filter(asset_groups::id.eq(vauban_web::services::virtual_group::virtual_asset_group_id()))
        .select(asset_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let (admin, user, removed, _, visit) =
        removal_setup(app, &mut conn, "stamp_all", Some(virtual_uuid), false).await;
    vauban_web::services::access_decision::stamp_live_mcp_source_group(
        &app.app_state,
        user,
        removed,
        Some(admin),
    )
    .await;
    assert_eq!(
        stamp_of(&mut conn, visit).await,
        (None, None),
        "still granted"
    );
    test_db::cleanup(&mut conn).await;
}

/// What the user keeps cannot be read (database error): every live visit
/// gets the removal's author, even one the kept group still grants (an
/// author too many only keeps one more person from reviewing; one too few
/// would let the author review their own cut), and none gets the group (a
/// group too many would be given back by an overturn without ground).
#[tokio::test]
#[serial]
async fn a_member_removal_whose_kept_grants_are_unreadable_stamps_every_visit() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (admin, user, removed, _, visit) =
        removal_setup(app, &mut conn, "stamp_unr", None, true).await;
    let mut lock = crate::common::RowHold::lock_table(app, "user_groups").await;
    let stamp = vauban_web::services::access_decision::stamp_live_mcp_source_group(
        &app.app_state,
        user,
        removed,
        Some(admin),
    );
    let other = async {
        lock.cancel_waiter("SELECT \"user_groups\"").await;
        lock.commit().await;
    };
    tokio::join!(stamp, other);
    assert_eq!(stamp_of(&mut conn, visit).await, (Some(admin), None));
    test_db::cleanup(&mut conn).await;
}

/// The stamp itself fails (database error): neither the group nor the
/// author is written, and the removal goes on (the failure is logged).
#[tokio::test]
#[serial]
async fn a_member_removal_whose_stamp_fails_writes_neither_group_nor_author() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (admin, user, removed, visit_id, visit) =
        removal_setup(app, &mut conn, "stamp_fail", None, false).await;
    let mut hold = crate::common::RowHold::take(app, "proxy_sessions", visit_id).await;
    let stamp = vauban_web::services::access_decision::stamp_live_mcp_source_group(
        &app.app_state,
        user,
        removed,
        Some(admin),
    );
    let other = async {
        hold.cancel_waiter("UPDATE \"proxy_sessions\"").await;
        hold.commit().await;
    };
    tokio::join!(stamp, other);
    assert_eq!(stamp_of(&mut conn, visit).await, (None, None));
    test_db::cleanup(&mut conn).await;
}

/// What the user keeps cannot be read and the author cannot be written
/// either: the visit is left as it was (no group, no author) and the
/// removal goes on (the failure is logged).
#[tokio::test]
#[serial]
async fn a_member_removal_whose_kept_grants_and_author_both_fail_writes_nothing() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (admin, user, removed, _, visit) =
        removal_setup(app, &mut conn, "stamp_both", None, true).await;
    let mut grants = crate::common::RowHold::lock_table(app, "user_groups").await;
    let mut visits = crate::common::RowHold::lock_table(app, "proxy_sessions").await;
    let stamp = vauban_web::services::access_decision::stamp_live_mcp_source_group(
        &app.app_state,
        user,
        removed,
        Some(admin),
    );
    let other = async {
        grants.cancel_waiter("SELECT \"user_groups\"").await;
        visits.cancel_waiter("UPDATE \"proxy_sessions\"").await;
        visits.commit().await;
        grants.commit().await;
    };
    tokio::join!(stamp, other);
    assert_eq!(stamp_of(&mut conn, visit).await, (None, None));
    test_db::cleanup(&mut conn).await;
}

/// No database connection: the stamp is skipped (logged) and the removal
/// goes on; nothing is written.
#[tokio::test]
#[serial]
async fn a_member_removal_without_a_database_connection_stamps_nothing() {
    use diesel_async::AsyncPgConnection;
    use diesel_async::pooled_connection::AsyncDieselConnectionManager;
    use diesel_async::pooled_connection::deadpool::Pool;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (admin, user, removed, _, visit) =
        removal_setup(app, &mut conn, "stamp_nodb", None, false).await;
    let mut dead = app.app_state.clone();
    dead.db_pool = Pool::builder(AsyncDieselConnectionManager::<AsyncPgConnection>::new(
        "postgresql://nobody:none@127.0.0.1:1/none",
    ))
    .max_size(1)
    .build()
    .unwrap();
    vauban_web::services::access_decision::stamp_live_mcp_source_group(
        &dead,
        user,
        removed,
        Some(admin),
    )
    .await;
    assert_eq!(stamp_of(&mut conn, visit).await, (None, None));
    test_db::cleanup(&mut conn).await;
}

/// Audit: terminating an ended visit again rewrote when, and for a visit
/// without a decision why, it ended. The first end stays; the proxy is
/// told again.
#[tokio::test]
#[serial]
async fn attack_terminating_an_ended_visit_again_rewrites_nothing() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("again")).await;
    let (visit, _) = crate::web::mcp_contestation_user_zone_e2e_test::seed_terminated_mcp(
        &mut conn,
        user.user.id,
        user.user.id,
    )
    .await;
    let ended = chrono::Utc::now() - chrono::Duration::hours(2);
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
        .set((
            proxy_sessions::disconnected_at.eq(ended),
            proxy_sessions::decision_id.eq(None::<String>),
            proxy_sessions::termination_reason.eq("access_revoked"),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let row = crate::web::mcp_gaps_e2e_test::load(&mut conn, visit).await;
    let proxy = crate::web::mcp_gaps_e2e_test::MockProxy::spawn(None, None);
    let again = vauban_web::services::session_termination::terminate_live_session(
        &proxy.state(app),
        &row,
        "user_terminated",
        Some(user.user.id),
    )
    .await
    .unwrap();
    assert_eq!(again.uuid, visit);
    let kept = crate::web::mcp_gaps_e2e_test::load(&mut conn, visit).await;
    assert_eq!(kept.disconnected_at, row.disconnected_at);
    assert_eq!(kept.termination_reason.as_deref(), Some("access_revoked"));
    assert_eq!(
        crate::web::mcp_gaps_e2e_test::terminates(&proxy.received().await),
        vec![(visit.to_string(), "user_terminated".to_string())]
    );
    test_db::cleanup(&mut conn).await;
}

/// A user who stops their own client ends their visit: nobody decided
/// anything against them. The page offers no Contest, the service refuses
/// one, and an administrator's cut keeps both.
#[tokio::test]
#[serial]
async fn a_visit_its_own_user_ends_is_not_a_decision_to_contest() {
    use vauban_web::services::access_contestation as svc;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("oe_a")).await;
    let owner = create_test_user(&mut conn, &app.auth_service, &unique_name("oe_u")).await;
    for (who, reason, contestable) in [
        (&owner, "owner_ended", false),
        (&admin, "user_terminated", true),
    ] {
        let visit = live_visit(&mut conn, owner.user.id, admin.user.id).await;
        // My Requests lists the visits that came with a reason.
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set(proxy_sessions::justification.eq("quarterly close"))
            .execute(&mut conn)
            .await
            .unwrap();
        let r = app
            .server
            .post(&format!("/api/v1/sessions/{visit}/terminate"))
            .add_header(header::AUTHORIZATION, app.api_key_header(&who.api_key))
            .await;
        assert_eq!(r.status_code().as_u16(), 200, "{}", r.text());
        assert_eq!(reason_of(&mut conn, visit).await.as_deref(), Some(reason));
        assert_eq!(cut_of(&mut conn, visit).await.1, Some(who.user.id));
        let html = app
            .server
            .get("/sessions/my-requests")
            .add_header(COOKIE, format!("access_token={}", owner.token))
            .await
            .text();
        let (asset, decision): (String, Option<String>) = proxy_sessions::table
            .inner_join(vauban_web::schema::assets::table)
            .filter(proxy_sessions::uuid.eq(visit))
            .select((
                vauban_web::schema::assets::name,
                proxy_sessions::decision_id,
            ))
            .first(&mut conn)
            .await
            .unwrap();
        assert!(html.contains(&asset), "listed: {asset}");
        // The trace keeps its decision id; the page shows none to contest.
        let decision = decision.expect("a decision id on record");
        assert_eq!(html.contains(&decision), contestable, "{reason}");
        assert_eq!(
            html.contains(&format!("contest-{visit}")),
            contestable,
            "{reason}"
        );

        let st = &app.app_state;
        let row = svc::load_session_by_uuid(st, visit).await.unwrap();
        let out = svc::open_contestation(st, &row, owner.user.id, "Please review this cut").await;
        assert_eq!(out.is_ok(), contestable, "{reason}: {out:?}");
        if let Err(e) = out {
            assert!(e.to_string().contains(svc::ENDED_BY_ITS_USER), "{e}");
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// The client is killed as soon as it asked for the end of its visit: the
/// caller hangs up while the row is being written. The visit ends all the
/// same, with its decision and both its audit lines.
#[tokio::test]
#[serial]
async fn attack_a_caller_that_hangs_up_does_not_stop_the_end_of_its_visit() {
    use shared::messages::AuditEventType;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let owner = create_test_user(&mut conn, &app.auth_service, &unique_name("oe_kill")).await;
    let visit = live_visit(&mut conn, owner.user.id, owner.user.id).await;
    let id: i32 = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select(proxy_sessions::id)
        .first(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    let server = axum_test::TestServer::new(crate::common::build_test_router(state)).unwrap();
    let mut hold = crate::common::RowHold::take(app, "proxy_sessions", id).await;
    {
        let ask = server
            .post(&format!("/api/v1/sessions/{visit}/terminate"))
            .add_header(header::AUTHORIZATION, app.api_key_header(&owner.api_key));
        tokio::select! {
            r = async { ask.await } => panic!("answered while the row is held: {}", r.text()),
            () = hold.wait_for_waiter("UPDATE") => {}
        }
    }
    hold.commit().await;
    let seen = || {
        let log = log.lock().unwrap();
        [
            AuditEventType::SessionTerminated,
            AuditEventType::McpAccessDecision,
        ]
        .iter()
        .all(|kind| log.iter().any(|line| line.0 == *kind))
    };
    for _ in 0..250 {
        if seen() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(seen(), "the audit lines of the end");
    assert_eq!(
        cut_of(&mut conn, visit).await,
        ("terminated".to_string(), Some(owner.user.id))
    );
    test_db::cleanup(&mut conn).await;
}

/// Attack: an administrator tries to close an account, and the database
/// refuses. They decided nothing about its visits: nobody is noted on them,
/// so the one who does close it is, and cannot judge their own decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_refused_closing_names_nobody_on_the_visits() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let tries =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("ca_try")).await;
    let closes =
        create_admin_user_with_mfa(&mut conn, &app.auth_service, &unique_name("ca_close")).await;
    for by in ["page", "api", "deletion"] {
        let target = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_kept")).await;
        let visit = live_visit(&mut conn, target.user.id, tries.user.id).await;
        let send = async |who: &TestUserWithMfa| {
            let user = &target.user;
            if by == "api" {
                let mut conn = app.get_conn().await;
                let admin = [vauban_web::models::api_key::ApiKeyScope::Admin];
                let (_, key) = create_real_api_key(&mut conn, who.user.id, &admin, None).await;
                return app
                    .server
                    .put(&format!("/api/v1/accounts/{}", user.uuid))
                    .add_header(header::AUTHORIZATION, app.api_key_header(&key))
                    .json(&json!({ "is_active": false }))
                    .await;
            }
            let csrf = app.generate_csrf_token();
            let code = crate::fixtures::current_totp_for(&who.mfa_secret);
            let path = format!("/accounts/users/{}", user.uuid);
            let (path, form) = if by == "page" {
                let named = [("username", &user.username), ("email", &user.email)];
                (path, named.map(|(k, v)| (k, v.clone())).to_vec())
            } else {
                (format!("{path}/delete"), vec![("totp_code", code)])
            };
            let mut form = form;
            form.push(("csrf_token", csrf.clone()));
            let cookie = format!("access_token={}; __vauban_csrf={csrf}", who.token);
            app.server
                .post(&path)
                .add_header(COOKIE, cookie)
                .form(&form)
                .await
        };
        let mut hold = RowHold::take(app, "users", target.user.id).await;
        let refused = async {
            hold.cancel_waiter("UPDATE \"users\"").await;
            hold.commit().await;
        };
        let (r, ()) = tokio::join!(send(&tries), refused);
        let said = flash_of(&r);
        assert!(
            !r.status_code().is_success() || said.contains("Failed"),
            "{by}: {said}"
        );
        assert_eq!(stamp_of(&mut conn, visit).await.0, None, "{by}");
        assert_eq!(
            cut_of(&mut conn, visit).await,
            ("active".into(), None),
            "{by}"
        );

        send(&closes).await;
        let closer = Some(closes.user.id);
        assert_eq!(
            cut_of(&mut conn, visit).await,
            ("terminated".into(), closer),
            "{by}"
        );
        assert_eq!(stamp_of(&mut conn, visit).await.0, closer, "{by}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a rule is changed, or deleted, over the API and the answer is
/// lost. The visits it ends name who asked, so that person cannot judge the
/// contestation of their own decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_api_rule_change_whose_answer_is_lost_still_names_its_author() {
    use shared::messages::AccessRequest;
    let app = TestApp::spawn().await;
    for by in ["edit", "deletion"] {
        let t = crate::web::mcp_visits_end_e2e_test::three_visits(app, "ca_api_lost").await;
        let mut state = crate::web::mcp_gaps_e2e_test::MockProxy::spawn(None, None).state(app);
        crate::common::fake_audit(&mut state, true);
        state.access_client = crate::web::mcp_handler_paths_e2e_test::access_losing(
            app,
            |r| {
                matches!(
                    r,
                    AccessRequest::DeleteAccessRule { .. } | AccessRequest::UpdateAccessRule { .. }
                )
            },
            |_| false,
        );
        let server = axum_test::TestServer::new(crate::common::build_test_router(state)).unwrap();
        let path = format!("/api/v1/access-rules/{}", t.rule);
        let request = if by == "edit" {
            server.put(&path).json(&json!({ "is_active": false }))
        } else {
            server.delete(&path)
        };
        let answer = request
            .add_header(header::AUTHORIZATION, app.api_key_header(&t.admin.api_key))
            .await;
        assert!(
            !answer.status_code().is_success(),
            "{by}: the answer is lost"
        );
        let mut conn = app.get_conn().await;
        for (_, visit) in &t.visits {
            assert_eq!(
                cut_of(&mut conn, *visit).await,
                ("terminated".into(), Some(t.admin.user.id)),
                "{by}"
            );
        }
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Attack: two administrators remove the same member at once, and the first
/// one's browser leaves before their removal ends. Both are authors of the cut.
#[tokio::test]
#[serial]
async fn attack_a_second_removal_never_erases_the_first_author() {
    use vauban_web::schema::access_rules;
    use vauban_web::services::access_contestation::decision_authors_of;
    use vauban_web::services::access_decision::stamp_live_mcp_source_group;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = crate::web::mcp_visits_end_e2e_test::three_visits(app, "ca_two").await;
    let other = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_twob")).await;
    let (_, visit) = t.visits[0];
    let group: i32 = access_rules::table
        .filter(access_rules::uuid.eq(t.rule))
        .select(access_rules::user_group_id)
        .first(&mut conn)
        .await
        .unwrap();
    let member = t.users[0].user.id;
    for by in [t.admin.user.id, other.user.id, other.user.id] {
        stamp_live_mcp_source_group(&app.app_state, member, group, Some(by)).await;
    }
    assert_eq!(stamp_of(&mut conn, visit).await.0, Some(other.user.id));
    let mut wanted = vec![t.admin.user.id, other.user.id];
    wanted.sort_unstable();
    assert_eq!(decision_authors_of(&app.app_state, visit).await, wanted);
    test_db::cleanup(&mut conn).await;
}

/// Attack: an administrator whose change took a visit's right then closes its
/// user's account with a form the database refuses. The closing takes back its
/// own note, never the one of the first change: they still judge nothing.
#[tokio::test]
#[serial]
async fn attack_a_refused_closing_never_erases_an_earlier_author() {
    use vauban_web::services::access_contestation::decision_authors_of;
    use vauban_web::services::access_decision::{forget_account_closer, stamp_account_closer};
    let app = TestApp::spawn().await;
    let state = &app.app_state;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_era")).await;
    let other = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_ero")).await;
    let target = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_eru")).await;
    let by = Some(admin.user.id);
    // The visit's own column free, then held by another administrator.
    for holder in [None, Some(other.user.id)] {
        let visit = live_visit(&mut conn, target.user.id, other.user.id).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set((
                proxy_sessions::metadata.eq(json!({"cut_also_by": [admin.user.id]})),
                proxy_sessions::decision_removal_by_id.eq(holder),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let noted = stamp_account_closer(state, target.user.id, by).await;
        assert!(noted.contains(&visit));
        forget_account_closer(state, &noted, by, None).await;
        assert_eq!(stamp_of(&mut conn, visit).await.0, holder);
        let authors = decision_authors_of(state, visit).await;
        assert!(authors.contains(&admin.user.id), "{authors:?}");
    }
    test_db::cleanup(&mut conn).await;
}

/// The account may be closed although nobody answered: its closer stays
/// noted. A refusal takes off this closer only, on the visits just noted.
#[tokio::test]
#[serial]
async fn a_closing_in_doubt_keeps_its_author() {
    use diesel::result::{DatabaseErrorKind, Error};
    use vauban_web::services::access_contestation::decision_authors_of;
    use vauban_web::services::access_decision::{
        database_error, forget_account_closer, stamp_account_closer,
    };
    use vauban_web::services::role_invariants::{CheckError, RoleViolation};
    // A rule that refuses leaves no doubt; the database may.
    let by_rule = CheckError::Violation(RoleViolation::LastActiveSuperuserDelete);
    assert!(database_error(&by_rule).is_none());
    assert!(database_error(&CheckError::Db(Error::NotFound)).is_some());
    let app = TestApp::spawn().await;
    let state = &app.app_state;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_dbt")).await;
    let other = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_dbo")).await;
    let target = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_dbu")).await;
    let visit = live_visit(&mut conn, target.user.id, admin.user.id).await;
    let (by, not_by) = (Some(admin.user.id), Some(other.user.id));
    let noted = stamp_account_closer(state, target.user.id, by).await;
    assert_eq!(noted, [visit]);
    // Both may close it: the second one is an author too, once.
    let authors = || decision_authors_of(state, visit);
    let beside = stamp_account_closer(state, target.user.id, not_by).await;
    assert_eq!(beside, [visit]);
    assert!(
        stamp_account_closer(state, target.user.id, not_by)
            .await
            .is_empty()
    );
    assert!(authors().await.contains(&other.user.id));
    assert!(authors().await.contains(&admin.user.id));
    forget_account_closer(state, &beside, not_by, None).await;
    assert_eq!(authors().await, [admin.user.id], "only their own note");
    assert!(
        stamp_account_closer(state, target.user.id, None)
            .await
            .is_empty()
    );

    let lost = Error::DatabaseError(DatabaseErrorKind::ClosedConnection, Box::new(String::new()));
    forget_account_closer(state, &noted, by, Some(&lost)).await;
    assert_eq!(stamp_of(&mut conn, visit).await.0, by, "in doubt");
    forget_account_closer(state, &[], by, None).await;
    forget_account_closer(state, &noted, not_by, None).await;
    assert_eq!(stamp_of(&mut conn, visit).await.0, by, "another's note");
    let away = crate::web::mcp_failure_paths_e2e_test::dead_pool(app);
    forget_account_closer(&away, &noted, by, None).await;
    assert_eq!(
        stamp_of(&mut conn, visit).await.0,
        by,
        "it could not be written"
    );
    // Sent twice at once: the other request closed the account.
    let set_open = async |conn: &mut diesel_async::AsyncPgConnection, open: bool| {
        use vauban_web::schema::users;
        diesel::update(users::table.filter(users::id.eq(target.user.id)))
            .set(users::is_active.eq(open))
            .execute(conn)
            .await
            .unwrap();
    };
    set_open(&mut conn, false).await;
    forget_account_closer(state, &noted, by, Some(&Error::NotFound)).await;
    assert_eq!(stamp_of(&mut conn, visit).await.0, by, "it is closed");
    set_open(&mut conn, true).await;
    forget_account_closer(state, &noted, by, Some(&Error::NotFound)).await;
    assert_eq!(stamp_of(&mut conn, visit).await.0, None);
    test_db::cleanup(&mut conn).await;
}

/// SECURITY (separation of duties): the database does not name the
/// administrator who cuts a visit, then answers again for the cut itself. The
/// visit ends, their UUID is on it, and they are an author of the decision.
#[tokio::test]
#[serial]
async fn attack_an_author_the_database_did_not_name_is_kept_with_the_cut() {
    use vauban_web::services::access_contestation as svc;
    use vauban_web::services::session_termination::{
        CUT_BY_UNREAD, decided_by, terminate_live_session,
    };
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let owner = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_out_o")).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_out_u")).await;
    let state = &app.app_state;
    let away = crate::web::mcp_failure_paths_e2e_test::dead_pool(app);

    // Cut by the service, then by the recheck: both say who may have done it.
    for by_recheck in [false, true] {
        let author =
            create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_out_a")).await;
        let who = author.user.uuid.to_string();
        let visit = live_visit(&mut conn, user.user.id, owner.user.id).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set(proxy_sessions::metadata.eq(json!({"kept": 1})))
            .execute(&mut conn)
            .await
            .unwrap();
        let by = decided_by(&away, &who).await;
        assert_eq!(by, None);
        if by_recheck {
            vauban_web::services::mcp_recheck::terminate_live_mcp_on_proxy_restart(state).await;
        } else {
            let live = svc::load_session_by_uuid(state, visit).await.unwrap();
            terminate_live_session(state, &live, "user_terminated", by)
                .await
                .unwrap();
        }
        // The database is back; the note goes with time only.
        assert_eq!(decided_by(state, &who).await, Some(author.user.id));
        vauban_web::services::session_termination::forget_unread_authors_for_tests();
        assert_eq!(cut_of(&mut conn, visit).await, ("terminated".into(), None));
        let noted: serde_json::Value = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(visit))
            .select(proxy_sessions::metadata)
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(noted[CUT_BY_UNREAD], json!([who]), "{by_recheck}: {noted}");
        assert_eq!(noted["kept"], 1);
        let authors = svc::decision_authors_of(state, visit).await;
        assert!(authors.contains(&author.user.id), "{authors:?}");
    }
    let after = live_visit(&mut conn, user.user.id, owner.user.id).await;
    let live = svc::load_session_by_uuid(state, after).await.unwrap();
    let ended = terminate_live_session(state, &live, "user_terminated", None).await;
    assert!(ended.is_ok());
    let row = svc::load_session_by_uuid(state, after).await.unwrap();
    assert!(
        row.metadata.get(CUT_BY_UNREAD).is_none(),
        "{}",
        row.metadata
    );
    test_db::cleanup(&mut conn).await;
}

/// SECURITY: a decision whose author is still not known is judged by nobody;
/// once they are, by anybody else.
#[tokio::test]
#[serial]
async fn attack_a_contestation_whose_author_is_unknown_is_judged_by_nobody() {
    use vauban_web::services::access_contestation as svc;
    use vauban_web::services::session_termination::CUT_BY_UNREAD;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let state = &app.app_state;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_un_a")).await;
    let approver = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_un_p")).await;
    let judge = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_un_j")).await;
    let (row, _) =
        crate::web::mcp_contestation_claims_e2e_test::contested(app, &mut conn, approver.user.id)
            .await;
    let who = author.user.uuid.to_string();
    let nobody = Uuid::new_v4().to_string();
    for (noted, by, refused) in [
        (
            json!([who, nobody]),
            judge.user.id,
            Some(svc::AUTHOR_UNKNOWN),
        ),
        (json!(["x"]), judge.user.id, Some(svc::AUTHOR_UNKNOWN)),
        (json!([1]), judge.user.id, Some(svc::AUTHOR_UNKNOWN)),
        (json!(who), judge.user.id, Some(svc::AUTHOR_UNKNOWN)),
        (json!([who]), author.user.id, Some("a decision you made")),
        (json!([who, who]), judge.user.id, None),
    ] {
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(row.session_uuid)))
            .set(proxy_sessions::metadata.eq(json!({ CUT_BY_UNREAD: noted })))
            .execute(&mut conn)
            .await
            .unwrap();
        let claimed = svc::claim_contestation(state, row.uuid, by).await;
        match refused {
            Some(why) => {
                let said = claimed.unwrap_err().to_string();
                assert!(said.contains(why), "{noted}: {said}");
            }
            None => assert_eq!(claimed.unwrap().claimed_by_id, Some(judge.user.id)),
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// SECURITY: the note of an author lasts as long as their action and the tries
/// it left to the background, though the database names them again meanwhile
/// for another request: the action itself still does not know them.
#[tokio::test]
#[serial]
async fn attack_a_second_request_does_not_make_the_first_cut_anonymous() {
    use vauban_web::services::access_contestation as svc;
    use vauban_web::services::mcp_change::change;
    use vauban_web::services::session_termination::{
        CUT_BY_UNREAD, acting, decided_by, terminate_live_session, while_acting,
    };
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_two_a")).await;
    let owner = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_two_o")).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_two_u")).await;
    let state = &app.app_state;
    let who = author.user.uuid.to_string();
    let mut visits = Vec::new();
    for _ in 0..3 {
        visits.push(live_visit(&mut conn, user.user.id, owner.user.id).await);
    }
    let cut = async |visit: Uuid| {
        let live = svc::load_session_by_uuid(state, visit).await.unwrap();
        terminate_live_session(state, &live, "asset_deleted", None)
            .await
            .unwrap();
        svc::load_session_by_uuid(state, visit)
            .await
            .unwrap()
            .metadata
    };

    let away = crate::web::mcp_failure_paths_e2e_test::dead_pool(app);
    let first = acting(&away, &who).await;
    assert!(first.is_some());
    // What the first action leaves to the background, as `end_all` does.
    let (go, wait) = tokio::sync::oneshot::channel::<()>();
    let (done, over) = tokio::sync::oneshot::channel::<()>();
    while_acting(first, async {
        std::mem::drop(tokio::spawn(change(async {
            let _ = wait.await;
            let _ = done.send(());
        })));
    })
    .await;

    // The database is back, and the same person sends another request.
    assert!(acting(state, &who).await.is_some());
    assert_eq!(decided_by(state, &who).await, Some(author.user.id));
    assert_eq!(cut(visits[0]).await[CUT_BY_UNREAD], json!([who]));
    assert_eq!(
        svc::decision_authors_of(state, visits[0]).await,
        [author.user.id]
    );

    // Over: still noted, for the background check that may cut the rest.
    go.send(()).unwrap();
    over.await.unwrap();
    assert_eq!(cut(visits[1]).await[CUT_BY_UNREAD], json!([who]));
    vauban_web::services::session_termination::forget_unread_authors_for_tests();
    assert!(cut(visits[2]).await.get(CUT_BY_UNREAD).is_none());
    test_db::cleanup(&mut conn).await;
}

/// SECURITY: an account is closed and the database goes away before its MCP
/// visit is ended. The visit ends once it answers, as the decision of the
/// administrator who closed the account, not of nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn attack_an_account_closed_during_an_outage_ends_its_visit_with_its_author() {
    use vauban_web::services::mcp_change::change;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let closer = create_admin_user(&mut conn, &app.auth_service, &unique_name("ca_cl_a")).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ca_cl_u")).await;
    let visit = live_visit(&mut conn, user.user.id, closer.user.id).await;
    // The row is held, and the statements that wait for it are cancelled: the
    // database refuses the first tries.
    let id: i32 = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select(proxy_sessions::id)
        .first(&mut conn)
        .await
        .unwrap();
    let mut hold = RowHold::take(app, "proxy_sessions", id).await;
    let state = &app.app_state;
    let close = change(
        vauban_web::services::rule_revoke::end_visits_of_closed_account(
            state,
            user.user.id,
            "account_deactivated",
            Some(closer.user.id),
        ),
    );
    let refuse = async {
        hold.cancel_waiter("UPDATE \"proxy_sessions\"").await;
        hold.commit().await;
    };
    let (ended, ()) = tokio::join!(close, refuse);
    assert_eq!(ended, 0, "not by the first try");
    let mut now = cut_of(&mut conn, visit).await;
    for _ in 0..200 {
        if now.0 == "terminated" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        now = cut_of(&mut conn, visit).await;
    }
    assert_eq!(now, ("terminated".to_string(), Some(closer.user.id)));
    test_db::cleanup(&mut conn).await;
}
