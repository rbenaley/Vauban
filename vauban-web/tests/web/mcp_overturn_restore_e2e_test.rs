//! What an overturn gives back, end to end (MCP Arch §13.4, §13.5, §13.6).
//!
//! A group removal stamps its group on the live visits it takes the
//! source of, and only the cut of that removal keeps it. An overturn gives
//! a group back only when the contested cut came from that group's
//! removal; any other cut (a tool disapproval here) is overturned without
//! giving anything back. Every group given back is audited, and one that
//! cannot be written is named and marked.
use axum::http::header::COOKIE;
use axum_test::TestServer;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use shared::ipc::IpcChannel;
use shared::messages::AuditEventType;
use std::sync::Arc;
use uuid::Uuid;
use vauban_web::ipc::ProxyMcpClient;
use vauban_web::models::asset::Asset;
use vauban_web::schema::{access_contestations, proxy_sessions, user_groups, vauban_groups};
use vauban_web::services::access_contestation as svc;

use super::mcp_rule_prune_e2e_test::{Fixture, catalogue, cookie, fixture, mcp_asset, pg, rule};
use crate::common::{AuditLog, TestApp, build_test_router, fake_audit_deciding, flash_of, test_db};
use crate::fixtures::{
    TestUser, create_admin_user, create_test_session_with_uuid, create_test_user, unique_name,
};

/// Web wired to a fake proxy-mcp (so a pass can push a narrowed tool list
/// instead of cutting the visit) and a fake audit deciding each line.
struct Bench {
    server: TestServer,
    audit: AuditLog,
    _mcp: IpcChannel,
}

impl Bench {
    async fn new(
        app: &TestApp,
        decide: impl Fn(&AuditEventType, &str) -> bool + Send + 'static,
    ) -> Self {
        let mut state = app.app_state.clone();
        let audit = fake_audit_deciding(&mut state, decide);
        let (web_side, mcp) = IpcChannel::pair().unwrap();
        let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
        std::mem::forget(web_side);
        let pump = Arc::clone(&client);
        tokio::spawn(async move { pump.process_incoming().await });
        state.proxy_mcp = Some(Arc::clone(&client));
        client.set_runtime(state.clone());
        let server = TestServer::new(build_test_router(state)).unwrap();
        Self {
            server,
            audit,
            _mcp: mcp,
        }
    }

    async fn post(
        &self,
        app: &TestApp,
        who: &TestUser,
        path: &str,
        extra: &[(&str, &str)],
    ) -> axum_test::TestResponse {
        let csrf = app.generate_csrf_token();
        let mut form: Vec<(&str, &str)> = vec![("csrf_token", csrf.as_str())];
        form.extend_from_slice(extra);
        let r = self
            .server
            .post(path)
            .add_header(COOKIE, cookie(who, &csrf))
            .form(&form)
            .await;
        assert!(
            matches!(r.status_code().as_u16(), 302 | 303),
            "{path}: {}",
            r.status_code()
        );
        r
    }

    /// The audit lines of `kind` seen so far, as JSON.
    fn lines(&self, kind: AuditEventType) -> Vec<serde_json::Value> {
        self.audit
            .lock()
            .unwrap()
            .iter()
            .filter(|(t, _)| *t == kind)
            .map(|(_, d)| serde_json::from_str(d).unwrap())
            .collect()
    }
}

/// A user in group A (the fixture's) and, when `b_grants`, in group B
/// too, both granting MCP `echo` and `purge` on one asset; the user has a
/// live visit on it.
struct Scene {
    f: Fixture,
    a_uuid: Uuid,
    b_id: Option<i32>,
    asset: Asset,
    user: TestUser,
    visit: Uuid,
}

async fn scene(app: &TestApp, tag: &str, b_grants: bool) -> Scene {
    let f = fixture(app, tag).await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["echo", "purge"], true)).await;
    rule(app, &f, (pg(&["echo", "purge"]), None, None)).await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(
        &mut conn,
        &app.auth_service,
        &unique_name(&format!("{tag}_u")),
    )
    .await;
    let mut groups = vec![f.ug_id];
    let b_id = if b_grants {
        let other = fixture(app, &format!("{tag}_b")).await;
        let b = Fixture {
            admin: other.admin,
            ug_id: other.ug_id,
            ag_id: f.ag_id,
            ag_uuid: f.ag_uuid,
        };
        rule(app, &b, (pg(&["echo", "purge"]), None, None)).await;
        groups.push(b.ug_id);
        Some(b.ug_id)
    } else {
        None
    };
    for g in groups {
        diesel::insert_into(user_groups::table)
            .values((
                user_groups::user_id.eq(user.user.id),
                user_groups::group_id.eq(g),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let visit = create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active")
        .await
        .1;
    let a_uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(f.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    Scene {
        f,
        a_uuid,
        b_id,
        asset,
        user,
        visit,
    }
}

async fn member_of(app: &TestApp, user: i32, group: i32) -> bool {
    let mut conn = app.get_conn().await;
    let n: i64 = user_groups::table
        .filter(user_groups::user_id.eq(user))
        .filter(user_groups::group_id.eq(group))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    n > 0
}

type VisitRow = (
    String,
    Option<String>,
    Option<i32>,
    Option<serde_json::Value>,
    Option<i32>,
    Option<i32>,
);

/// `(status, termination_reason, source group, source groups, decision
/// author, removal author)` of a visit.
async fn visit_row(app: &TestApp, visit: Uuid) -> VisitRow {
    let mut conn = app.get_conn().await;
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select((
            proxy_sessions::status,
            proxy_sessions::termination_reason,
            proxy_sessions::decision_source_group_id,
            proxy_sessions::decision_source_group_ids,
            proxy_sessions::decision_by_id,
            proxy_sessions::decision_removal_by_id,
        ))
        .first(&mut conn)
        .await
        .unwrap()
}

/// The subject contests the cut of `visit`; returns the contestation.
async fn contest(
    app: &TestApp,
    s: &Scene,
) -> vauban_web::models::access_contestation::AccessContestation {
    let session = svc::load_session_by_uuid(&app.app_state, s.visit)
        .await
        .unwrap();
    svc::open_contestation(
        &app.app_state,
        &session,
        s.user.user.id,
        "I still needed this access for the close",
    )
    .await
    .unwrap()
}

/// The exact scenario: a user in A and B (both granting the asset) is
/// removed from A; B keeps the visit, so the removal stamps nothing on it.
/// Later an administrator disapproves a tool and the visit is cut for it;
/// the cut is contested and overturned. The user is NOT put back in A, the
/// flash says no group is restored, and the decision line lists no group.
#[tokio::test]
#[serial]
async fn gwt_overturning_a_tool_cut_does_not_give_back_a_group_removed_earlier() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app, |_, _| true).await;
    let s = scene(app, "ovr_tool", true).await;
    let a = s.f.ug_id;

    b.post(
        app,
        &s.f.admin,
        &format!(
            "/accounts/groups/{}/members/{}/remove",
            s.a_uuid, s.user.user.uuid
        ),
        &[],
    )
    .await;
    assert!(!member_of(app, s.user.user.id, a).await);
    let row = visit_row(app, s.visit).await;
    assert_eq!(row.0, "active", "B still grants the visit");
    assert_eq!(
        (row.2, row.3.clone(), row.5),
        (None, None, None),
        "not the removal's cut: nothing stamped"
    );

    b.post(
        app,
        &s.f.admin,
        &format!("/assets/manage/{}/disapprove-mcp-tool", s.asset.uuid),
        &[("tool_name", "purge")],
    )
    .await;
    let row = visit_row(app, s.visit).await;
    assert_eq!(row.0, "terminated", "the disapproval cut the visit");
    assert_eq!(
        row.1.as_deref(),
        Some(
            shared::access_rule_revoke::tool_disapproved_sentence("purge", &s.asset.name).as_str()
        )
    );
    assert_eq!((row.2, row.3.clone()), (None, None));

    let c = contest(app, &s).await;
    let mut conn = app.get_conn().await;
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_tool_r")).await;
    let r = b
        .post(
            app,
            &reviewer,
            &format!("/sessions/mcp/contestations/{}/overturn", c.uuid),
            &[("resolution_note", "the purge was part of the plan")],
        )
        .await;
    assert!(
        flash_of(&r).contains(
            "Decision overturned — no group to restore: this cut did not come from a group removal. The subject must Connect again"
        ),
        "{}",
        flash_of(&r)
    );
    assert!(
        !member_of(app, s.user.user.id, a).await,
        "A is not given back"
    );
    assert!(member_of(app, s.user.user.id, s.b_id.unwrap()).await);
    let after: (String, Option<i32>, Option<chrono::DateTime<chrono::Utc>>) =
        access_contestations::table
            .filter(access_contestations::id.eq(c.id))
            .select((
                access_contestations::status,
                access_contestations::restore_group_id,
                access_contestations::restore_applied_at,
            ))
            .first(&mut conn)
            .await
            .unwrap();
    assert_eq!(after, ("overturned".to_string(), None, None));
    let resolved = b.lines(AuditEventType::McpContestationResolved);
    let line = resolved.last().expect("the decision is audited");
    assert_eq!(line["status"], "overturned");
    assert_eq!(line["restore_group_ids"], serde_json::json!([]));
    assert_eq!(line["restore_group_id"], serde_json::Value::Null);
    assert!(
        b.lines(AuditEventType::GroupMemberAdded).is_empty(),
        "no group given back, none announced"
    );
    test_db::cleanup(&mut conn).await;
}

/// The removal's own cut: a user only in A is removed from A, the pass
/// right after it cuts the visit and keeps A on it. Overturned, the user is
/// back in A; the decision line lists A, and the restore is audited
/// (`GroupMemberAdded`, `action` `contestation_restore`).
#[tokio::test]
#[serial]
async fn gwt_overturning_a_removal_cut_gives_the_group_back_audited() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app, |_, _| true).await;
    let s = scene(app, "ovr_rm", false).await;
    let a = s.f.ug_id;
    b.post(
        app,
        &s.f.admin,
        &format!(
            "/accounts/groups/{}/members/{}/remove",
            s.a_uuid, s.user.user.uuid
        ),
        &[],
    )
    .await;
    let row = visit_row(app, s.visit).await;
    assert_eq!(row.0, "terminated", "the removal took the visit's source");
    assert_eq!(row.2, Some(a));
    assert_eq!(row.3, Some(serde_json::json!([a])));
    assert_eq!(row.4, Some(s.f.admin.user.id), "cut by the removal's pass");
    assert_eq!(row.5, Some(s.f.admin.user.id), "the removal's author");

    let c = contest(app, &s).await;
    let mut conn = app.get_conn().await;
    let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_rm_r")).await;
    // The reviewer's page offers to give back the removed group.
    let page = app
        .server
        .get(&format!("/sessions/mcp/contestations/{}", c.uuid))
        .add_header(COOKIE, format!("access_token={}", reviewer.token))
        .await
        .text();
    assert!(page.contains("Overturn &amp; restore group"), "{page}");
    let r = b
        .post(
            app,
            &reviewer,
            &format!("/sessions/mcp/contestations/{}/overturn", c.uuid),
            &[],
        )
        .await;
    assert!(
        flash_of(&r).contains(
            "Decision overturned — group membership restored; subject must Connect again"
        ),
        "{}",
        flash_of(&r)
    );
    assert!(member_of(app, s.user.user.id, a).await, "A is given back");
    let applied: Option<chrono::DateTime<chrono::Utc>> = access_contestations::table
        .filter(access_contestations::id.eq(c.id))
        .select(access_contestations::restore_applied_at)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(applied.is_some());

    let resolved = b.lines(AuditEventType::McpContestationResolved);
    assert_eq!(
        resolved.last().unwrap()["restore_group_ids"],
        serde_json::json!([a])
    );
    let added = b.lines(AuditEventType::GroupMemberAdded);
    assert_eq!(added.len(), 1, "{added:?}");
    assert_eq!(added[0]["action"], "contestation_restore");
    assert_eq!(added[0]["group"], s.a_uuid.to_string());
    assert_eq!(added[0]["group_id"], a);
    assert_eq!(added[0]["member"], s.user.user.uuid.to_string());
    assert_eq!(added[0]["contestation_id"], c.uuid.to_string());
    // The restore line follows the decision line.
    let order: Vec<AuditEventType> = b.audit.lock().unwrap().iter().map(|(t, _)| *t).collect();
    let decided = order
        .iter()
        .rposition(|t| *t == AuditEventType::McpContestationResolved)
        .unwrap();
    let restored = order
        .iter()
        .rposition(|t| *t == AuditEventType::GroupMemberAdded)
        .unwrap();
    assert!(decided < restored);
    test_db::cleanup(&mut conn).await;
}

/// The removal of A races a tool cut on the same visit, in both orders,
/// forced on the visit's row: whichever cut lands keeps A only when it is
/// the removal's own (`access_revoked` / `no_tools_granted`); a tool cut
/// never keeps it, so its overturn gives nothing back.
#[tokio::test]
#[serial]
async fn battle_mcp_a_removal_and_a_tool_cut_race_on_one_visit() {
    let app = TestApp::spawn().await;
    for removal_first in [true, false] {
        removal_races_a_tool_cut(app, removal_first).await;
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

async fn removal_races_a_tool_cut(app: &TestApp, removal_first: bool) {
    use vauban_web::services::access_decision::{
        GroupRemoval, REMOVAL_CUT_REASONS, during_group_removal, stamp_live_mcp_source_group,
    };
    let s = scene(
        app,
        if removal_first {
            "ovr_bat1"
        } else {
            "ovr_bat2"
        },
        false,
    )
    .await;
    let a = s.f.ug_id;
    let state = app.app_state.clone();
    // The removal: stamped, then the membership goes.
    stamp_live_mcp_source_group(&state, s.user.user.id, a, Some(s.f.admin.user.id)).await;
    state
        .access_client
        .remove_group_member(a, s.user.user.id)
        .await
        .unwrap();
    let session = svc::load_session_by_uuid(&state, s.visit).await.unwrap();
    let visit_id = session.id;
    let tool_reason =
        shared::access_rule_revoke::tool_disapproved_wire_reason("purge", &s.asset.name);

    let mut hold = crate::common::RowHold::take(app, "proxy_sessions", visit_id).await;
    let removal_pass = {
        let state = state.clone();
        let user = s.user.user.id;
        let admin = s.f.admin.user.id;
        async move {
            during_group_removal(
                GroupRemoval {
                    user_id: user,
                    group_ids: vec![a],
                    reasons: REMOVAL_CUT_REASONS,
                },
                vauban_web::services::mcp_recheck::notify_policy_changed(&state, Some(admin)),
            )
            .await;
        }
    };
    let tool_cut = {
        let state = state.clone();
        let session = session.clone();
        let reason = tool_reason.clone();
        let admin = s.f.admin.user.id;
        async move {
            vauban_web::services::session_termination::terminate_live_session(
                &state,
                &session,
                &reason,
                Some(admin),
            )
            .await
            .unwrap();
        }
    };
    let first = tokio::spawn(async move {
        if removal_first {
            removal_pass.await;
        } else {
            tool_cut.await;
        }
    });
    hold.wait_for_waiters("UPDATE \"proxy_sessions\"", 1).await;
    // Not spawned yet: the second contender queues behind the first.
    let second_state = state.clone();
    let session2 = session.clone();
    let reason2 = tool_reason.clone();
    let user = s.user.user.id;
    let admin = s.f.admin.user.id;
    let second = tokio::spawn(async move {
        if removal_first {
            vauban_web::services::session_termination::terminate_live_session(
                &second_state,
                &session2,
                &reason2,
                Some(admin),
            )
            .await
            .unwrap();
        } else {
            during_group_removal(
                GroupRemoval {
                    user_id: user,
                    group_ids: vec![a],
                    reasons: REMOVAL_CUT_REASONS,
                },
                vauban_web::services::mcp_recheck::notify_policy_changed(
                    &second_state,
                    Some(admin),
                ),
            )
            .await;
        }
    });
    hold.wait_for_waiters("UPDATE \"proxy_sessions\"", 2).await;
    hold.commit().await;
    first.await.unwrap();
    second.await.unwrap();

    let row = visit_row(app, s.visit).await;
    assert_eq!(row.0, "terminated");
    let tool_won = row
        .1
        .as_deref()
        .is_some_and(|r| shared::access_rule_revoke::reason_code(r) == Some("tool_disapproved"));
    // The first to take the row's lock is the cut that stays.
    assert_eq!(tool_won, !removal_first, "{:?}", row.1);
    if tool_won {
        assert_eq!(
            (row.2, row.3.clone()),
            (None, None),
            "a tool cut keeps no group"
        );
    } else {
        assert!(
            matches!(
                row.1.as_deref(),
                Some("access_revoked") | Some("no_tools_granted")
            ),
            "{:?}",
            row.1
        );
        assert_eq!(row.2, Some(a), "the removal's own cut keeps A");
    }
    assert_eq!(
        row.5,
        Some(s.f.admin.user.id),
        "the removal's author is kept either way"
    );
    // Whatever won, an overturn gives A back only for the removal's cut.
    let c = contest(app, &s).await;
    let mut conn = app.get_conn().await;
    let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_bat_r")).await;
    let outcome = svc::overturn_contestation(&state, c.uuid, reviewer.user.id, "")
        .await
        .unwrap();
    assert_eq!(member_of(app, s.user.user.id, a).await, !tool_won);
    assert_eq!(outcome.restored.is_empty(), tool_won);
}

/// The restore of a group fails (a database error on the membership
/// write): its line, sent first, is corrected
/// (`contestation_restore_not_applied`), the contestation stays overturned
/// with `restore_applied_at` empty, the outcome names the group, and the
/// page marks the restore as not applied.
#[tokio::test]
#[serial]
async fn an_overturn_whose_group_restore_fails_is_marked() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let mut state = app.app_state.clone();
    let audit = crate::common::fake_audit(&mut state, true);
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_fail_a")).await;
    let (c, subject) =
        crate::web::mcp_contestation_claims_e2e_test::contested(app, &mut conn, author.user.id)
            .await;
    let group =
        crate::fixtures::create_test_vauban_group(&mut conn, &unique_name("ovr-fail-g")).await;
    let group_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(c.session_uuid)))
        .set((
            proxy_sessions::decision_source_group_id.eq(Some(group_id)),
            proxy_sessions::decision_source_group_ids.eq(Some(serde_json::json!([group_id]))),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_fail_r")).await;
    // The membership write fails (a database error).
    let mut lock = crate::common::RowHold::lock_table(app, "user_groups").await;
    let task = tokio::spawn({
        let state = state.clone();
        let reviewer = reviewer.user.id;
        async move { svc::overturn_contestation(&state, c.uuid, reviewer, "justified").await }
    });
    lock.cancel_waiter("INSERT INTO \"user_groups\"").await;
    lock.commit().await;
    let outcome = task.await.unwrap().unwrap();
    let lines = audit.lock().unwrap().clone();
    let decided: serde_json::Value = lines
        .iter()
        .find(|(t, _)| *t == AuditEventType::McpContestationResolved)
        .map(|(_, d)| serde_json::from_str(d).unwrap())
        .expect("the decision is audited");
    assert_eq!(decided["status"], "overturned");
    assert_eq!(decided["restore_group_ids"], serde_json::json!([group_id]));
    let restore: Vec<serde_json::Value> = lines
        .iter()
        .filter(|(t, _)| *t == AuditEventType::GroupMemberAdded)
        .map(|(_, d)| serde_json::from_str(d).unwrap())
        .collect();
    assert_eq!(restore.len(), 2, "announced, then corrected: {restore:?}");
    assert_eq!(
        (restore[0]["action"].clone(), restore[0]["applied"].clone()),
        (
            serde_json::json!("contestation_restore"),
            serde_json::json!(true)
        )
    );
    assert_eq!(
        (restore[1]["action"].clone(), restore[1]["applied"].clone()),
        (
            serde_json::json!("contestation_restore_not_applied"),
            serde_json::json!(false)
        )
    );
    assert_eq!(restore[1]["group_id"], group_id);
    assert!(outcome.restored.is_empty());
    assert_eq!(outcome.not_restored.len(), 1);
    assert!(!member_of(app, subject, group_id).await);
    let row: (String, Option<i32>, Option<chrono::DateTime<chrono::Utc>>) =
        access_contestations::table
            .filter(access_contestations::id.eq(c.id))
            .select((
                access_contestations::status,
                access_contestations::restore_group_id,
                access_contestations::restore_applied_at,
            ))
            .first(&mut conn)
            .await
            .unwrap();
    assert_eq!(row, ("overturned".to_string(), Some(group_id), None));
    // The page marks it, and names the group that is missing: not the one
    // given back, though it is the first of the two.
    let (back, missing) = (unique_name("ovr-back-g"), unique_name("ovr-missing-g"));
    let given = crate::fixtures::create_test_vauban_group(&mut conn, &back).await;
    crate::fixtures::add_user_to_vauban_group(&mut conn, subject, &given).await;
    let given_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(given))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    for (id, name) in [(group_id, &missing), (given_id, &back)] {
        diesel::update(vauban_groups::table.filter(vauban_groups::id.eq(id)))
            .set(vauban_groups::name.eq(name))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let not_applied =
        |name: &str| format!("Not applied — add the subject to the group manually: {name}</dd>");
    let restored = |name: &str| format!("data-testid=\"contestation-restored-group\">{name}</dd>");
    let both = Some(serde_json::json!([given_id, group_id]));
    for (kept, first, applied, says) in [
        (
            both.clone(),
            given_id,
            None,
            vec![restored(&back), not_applied(&missing)],
        ),
        (
            both,
            given_id,
            Some(chrono::Utc::now()),
            vec![restored(&format!("{back}, {missing}"))],
        ),
        // The visit no longer says which groups its cut took.
        (None, group_id, None, vec![not_applied(&missing)]),
        (
            None,
            group_id,
            Some(chrono::Utc::now()),
            vec![restored(&missing)],
        ),
    ] {
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(c.session_uuid)))
            .set((
                proxy_sessions::decision_source_group_id.eq(kept.as_ref().map(|_| given_id)),
                proxy_sessions::decision_source_group_ids.eq(kept),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        diesel::update(access_contestations::table.filter(access_contestations::id.eq(c.id)))
            .set((
                access_contestations::restore_group_id.eq(first),
                access_contestations::restore_applied_at.eq(applied),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let page = app
            .server
            .get(&format!("/sessions/mcp/contestations/{}", c.uuid))
            .add_header(COOKIE, format!("access_token={}", reviewer.token))
            .await
            .text();
        for sentence in &says {
            assert!(page.contains(sentence), "{sentence}");
        }
        assert_eq!(
            page.contains("Not applied"),
            applied.is_none(),
            "only while one is missing"
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// Separation of duties when another administrator's change cuts the visit
/// before the removal's own pass: the administrator who removed the user
/// (stamped first) and the one whose pass cut the visit are both authors;
/// neither can claim the contestation (frozen refusal sentence).
#[tokio::test]
#[serial]
async fn battle_mcp_the_removal_author_stays_excluded_when_another_admin_cuts_first() {
    use vauban_web::services::access_decision::stamp_live_mcp_source_group;
    let app = TestApp::spawn().await;
    let s = scene(app, "ovr_sod", false).await;
    let a = s.f.ug_id;
    let mut conn = app.get_conn().await;
    let other_admin =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_sod_p")).await;
    let state = app.app_state.clone();
    // The removal by the fixture's admin: stamped, membership gone...
    stamp_live_mcp_source_group(&state, s.user.user.id, a, Some(s.f.admin.user.id)).await;
    state
        .access_client
        .remove_group_member(a, s.user.user.id)
        .await
        .unwrap();
    // ...and before its own pass, another administrator's pass cuts it.
    vauban_web::services::mcp_recheck::notify_policy_changed(&state, Some(other_admin.user.id))
        .await;
    // The removal's own pass then finds nothing left to cut.
    vauban_web::services::mcp_recheck::notify_policy_changed(&state, Some(s.f.admin.user.id)).await;
    let row = visit_row(app, s.visit).await;
    assert_eq!(row.0, "terminated");
    assert_eq!(
        row.4,
        Some(other_admin.user.id),
        "cut by the other admin's pass"
    );
    assert_eq!(
        row.5,
        Some(s.f.admin.user.id),
        "the removal's author is kept"
    );
    let c = contest(app, &s).await;
    for who in [s.f.admin.user.id, other_admin.user.id] {
        let err = svc::claim_contestation(&state, c.uuid, who)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(
                "You cannot review a contestation of a decision you made or of a visit you approved (separation of duties)"
            ),
            "{err}"
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// The contested visit is gone (purged): the reviewer's page still offers
/// the overturn, but no group to give back.
#[tokio::test]
#[serial]
async fn a_contestation_whose_visit_is_gone_offers_no_group_back() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app, |_, _| true).await;
    let s = scene(app, "ovr_gone", false).await;
    b.post(
        app,
        &s.f.admin,
        &format!(
            "/accounts/groups/{}/members/{}/remove",
            s.a_uuid, s.user.user.uuid
        ),
        &[],
    )
    .await;
    let c = contest(app, &s).await;
    let mut conn = app.get_conn().await;
    diesel::delete(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.visit)))
        .execute(&mut conn)
        .await
        .unwrap();
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_gone_r")).await;
    let page = app
        .server
        .get(&format!("/sessions/mcp/contestations/{}", c.uuid))
        .add_header(COOKIE, format!("access_token={}", reviewer.token))
        .await
        .text();
    assert!(!page.contains("Overturn &amp; restore group"), "{page}");
    assert!(page.contains("Overturn"), "{page}");
    test_db::cleanup(&mut conn).await;
}

/// A removal stamps only the visits its own group granted. The user is in
/// A (granting asset X) and B, whose rule on asset Y has expired while the
/// visit on Y is not yet cut. Removing the user from A stamps the visit on
/// X with A and its author, and leaves the visit on Y unstamped: A never
/// granted Y, so the pass that cuts Y keeps no group and its overturn gives
/// A back to no one.
#[tokio::test]
#[serial]
async fn gwt_a_removal_stamps_no_visit_its_group_never_granted() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app, |_, _| true).await;
    let s = scene(app, "ovr_foreign", false).await;
    let a = s.f.ug_id;
    let other = fixture(app, "ovr_foreign_b").await;
    let y = mcp_asset(app, other.ag_id, catalogue(&["echo"], true)).await;
    let b_rule = rule(app, &other, (pg(&["echo"]), None, None)).await;
    let mut conn = app.get_conn().await;
    diesel::update(
        vauban_web::schema::access_rules::table
            .filter(vauban_web::schema::access_rules::uuid.eq(b_rule)),
    )
    .set(
        vauban_web::schema::access_rules::valid_until
            .eq(chrono::Utc::now() - chrono::Duration::hours(1)),
    )
    .execute(&mut conn)
    .await
    .unwrap();
    diesel::insert_into(user_groups::table)
        .values((
            user_groups::user_id.eq(s.user.user.id),
            user_groups::group_id.eq(other.ug_id),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let on_y = create_test_session_with_uuid(&mut conn, s.user.user.id, y.id, "mcp", "active")
        .await
        .1;

    b.post(
        app,
        &s.f.admin,
        &format!(
            "/accounts/groups/{}/members/{}/remove",
            s.a_uuid, s.user.user.uuid
        ),
        &[],
    )
    .await;
    let on_x = visit_row(app, s.visit).await;
    assert_eq!(on_x.0, "terminated");
    assert_eq!(
        (on_x.2, on_x.3.clone()),
        (Some(a), Some(serde_json::json!([a])))
    );
    assert_eq!(on_x.5, Some(s.f.admin.user.id), "the removal's own cut");
    let row = visit_row(app, on_y).await;
    assert_eq!(row.0, "terminated", "the expired rule no longer grants Y");
    assert_eq!(
        (row.2, row.3.clone(), row.5),
        (None, None, None),
        "A never granted Y: nothing stamped"
    );

    let session = svc::load_session_by_uuid(&app.app_state, on_y)
        .await
        .unwrap();
    let c = svc::open_contestation(
        &app.app_state,
        &session,
        s.user.user.id,
        "I still needed this access for the close",
    )
    .await
    .unwrap();
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_foreign_r")).await;
    let outcome = svc::overturn_contestation(&app.app_state, c.uuid, reviewer.user.id, "")
        .await
        .unwrap();
    assert!(outcome.restored.is_empty(), "{:?}", outcome.restored);
    assert!(
        !member_of(app, s.user.user.id, a).await,
        "A is not given back"
    );
    test_db::cleanup(&mut conn).await;
}

/// Through the form: the membership write of the restore fails (a
/// database error). The overturn stands, the group is not given back, and
/// the flash names the group (frozen sentence).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_overturn_whose_restore_fails_names_the_group_in_its_flash() {
    let app = TestApp::spawn().await;
    let b = Bench::new(app, |_, _| true).await;
    let s = scene(app, "ovr_flash", false).await;
    let a = s.f.ug_id;
    b.post(
        app,
        &s.f.admin,
        &format!(
            "/accounts/groups/{}/members/{}/remove",
            s.a_uuid, s.user.user.uuid
        ),
        &[],
    )
    .await;
    let c = contest(app, &s).await;
    let mut conn = app.get_conn().await;
    let reviewer =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_flash_r")).await;
    let mut lock = crate::common::RowHold::lock_table(app, "user_groups").await;
    let fail_restore = async {
        lock.cancel_waiter("INSERT INTO \"user_groups\"").await;
        lock.commit().await;
    };
    let path = format!("/sessions/mcp/contestations/{}/overturn", c.uuid);
    let (r, ()) = tokio::join!(b.post(app, &reviewer, &path, &[]), fail_restore);
    let name: String = vauban_groups::table
        .filter(vauban_groups::id.eq(a))
        .select(vauban_groups::name)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(
        flash_of(&r).contains(&format!(
            "Decision overturned, but the subject was not added back to: {name}. Add them to the group manually"
        )),
        "{}",
        flash_of(&r)
    );
    assert!(!member_of(app, s.user.user.id, a).await);
    let status: String = access_contestations::table
        .filter(access_contestations::id.eq(c.id))
        .select(access_contestations::status)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(status, "overturned");
    test_db::cleanup(&mut conn).await;
}

/// A group the audit refuses to log as given back is not given back: no
/// membership write is attempted, the outcome names it, and the overturn
/// itself (confirmed) stands with `restore_applied_at` empty.
#[tokio::test]
#[serial]
async fn attack_a_group_restore_the_audit_refuses_is_not_given_back() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let mut state = app.app_state.clone();
    let audit = fake_audit_deciding(&mut state, |t, _| *t != AuditEventType::GroupMemberAdded);
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_ref_a")).await;
    let (c, subject) =
        crate::web::mcp_contestation_claims_e2e_test::contested(app, &mut conn, author.user.id)
            .await;
    let group =
        crate::fixtures::create_test_vauban_group(&mut conn, &unique_name("ovr-ref-g")).await;
    let group_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(c.session_uuid)))
        .set((
            proxy_sessions::decision_source_group_id.eq(Some(group_id)),
            proxy_sessions::decision_source_group_ids.eq(Some(serde_json::json!([group_id]))),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("ovr_ref_r")).await;
    let outcome = svc::overturn_contestation(&state, c.uuid, reviewer.user.id, "justified")
        .await
        .unwrap();
    assert!(outcome.restored.is_empty());
    assert_eq!(outcome.not_restored.len(), 1);
    assert!(!member_of(app, subject, group_id).await, "nothing written");
    let restore: Vec<String> = audit
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == AuditEventType::GroupMemberAdded)
        .map(|(_, d)| d.clone())
        .collect();
    assert_eq!(restore.len(), 1, "asked once, refused: {restore:?}");
    assert!(restore[0].contains("\"applied\":true"));
    let applied: Option<chrono::DateTime<chrono::Utc>> = access_contestations::table
        .filter(access_contestations::id.eq(c.id))
        .select(access_contestations::restore_applied_at)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(applied.is_none());
    test_db::cleanup(&mut conn).await;
}

/// vauban-access gives the group back and its answer is lost: the log and
/// the page do not deny it. When the membership cannot be read either, the
/// line says that nobody knows, and the page asks to look.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_overturn_whose_answer_is_lost_says_what_was_done() {
    use crate::web::mcp_handler_paths_e2e_test::access_losing;
    use shared::messages::AccessRequest;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for readable in [true, false] {
        let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("ovl_a")).await;
        let (c, subject) =
            crate::web::mcp_contestation_claims_e2e_test::contested(app, &mut conn, author.user.id)
                .await;
        let group =
            crate::fixtures::create_test_vauban_group(&mut conn, &unique_name("ovl-g")).await;
        let group_id: i32 = vauban_groups::table
            .filter(vauban_groups::uuid.eq(group))
            .select(vauban_groups::id)
            .first(&mut conn)
            .await
            .unwrap();
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(c.session_uuid)))
            .set((
                proxy_sessions::decision_source_group_id.eq(Some(group_id)),
                proxy_sessions::decision_source_group_ids.eq(Some(serde_json::json!([group_id]))),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let reviewer = create_admin_user(&mut conn, &app.auth_service, &unique_name("ovl_r")).await;
        let mut state = app.app_state.clone();
        let audit = crate::common::fake_audit(&mut state, true);
        let joins = |r: &AccessRequest| matches!(r, AccessRequest::AddGroupMember { .. });
        state.access_client = access_losing(app, joins, |_| false);
        let decide = svc::overturn_contestation(&state, c.uuid, reviewer.user.id, "justified");
        let outcome = if readable {
            decide.await.unwrap()
        } else {
            let mut lock = crate::common::RowHold::lock_table(app, "user_groups").await;
            let (outcome, ()) = tokio::join!(decide, async {
                lock.cancel_waiter("INSERT INTO \"user_groups\"").await;
                // The members are read again after each wait.
                for _ in 0..=vauban_web::services::mcp_lost_answer::LOOK_WAITS.len() {
                    lock.cancel_waiter("SELECT EXISTS").await;
                }
                lock.commit().await;
            });
            outcome.unwrap()
        };
        assert_eq!(member_of(app, subject, group_id).await, readable);
        assert_eq!(outcome.restored.len(), usize::from(readable));
        assert_eq!(outcome.not_restored.len(), usize::from(!readable));
        assert_eq!(outcome.row.restore_applied_at.is_some(), readable);
        let said: Vec<serde_json::Value> = audit
            .lock()
            .unwrap()
            .iter()
            .filter(|(t, _)| *t == AuditEventType::GroupMemberAdded)
            .map(|(_, d)| serde_json::from_str(d).unwrap())
            .collect();
        assert_eq!(said.len(), if readable { 1 } else { 2 }, "{said:?}");
        if !readable {
            assert_eq!(said[1]["action"], "contestation_restore_unknown");
            assert_eq!(said[1]["applied"], serde_json::Value::Null);
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// A contested removal of one group, its reviewer and a state whose audit
/// accepts: (contestation, subject, group, reviewer, state, audit).
async fn one_group_to_give_back(
    app: &TestApp,
    conn: &mut vauban_web::db::DbConnection,
    prefix: &str,
) -> (
    vauban_web::models::access_contestation::AccessContestation,
    i32,
    i32,
    i32,
    vauban_web::AppState,
    crate::common::AuditLog,
) {
    let author = create_admin_user(conn, &app.auth_service, &unique_name(prefix)).await;
    let (c, subject) =
        crate::web::mcp_contestation_claims_e2e_test::contested(app, conn, author.user.id).await;
    let group = crate::fixtures::create_test_vauban_group(conn, &unique_name(prefix)).await;
    let group_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group))
        .select(vauban_groups::id)
        .first(conn)
        .await
        .unwrap();
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(c.session_uuid)))
        .set((
            proxy_sessions::decision_source_group_id.eq(Some(group_id)),
            proxy_sessions::decision_source_group_ids.eq(Some(serde_json::json!([group_id]))),
        ))
        .execute(conn)
        .await
        .unwrap();
    let reviewer = create_admin_user(conn, &app.auth_service, &unique_name(prefix)).await;
    let mut state = app.app_state.clone();
    let audit = crate::common::fake_audit(&mut state, true);
    state.access_client =
        crate::web::mcp_handler_paths_e2e_test::access_losing(app, |_| false, |_| false);
    (c, subject, group_id, reviewer.user.id, state, audit)
}

/// The group is given back, then the database refuses the last write of the
/// overturn: the reviewer is not told that nothing changed, and the row says
/// the restore once the database accepts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_overturn_whose_last_write_fails_is_not_said_undone() {
    const NOTES: &str = "UPDATE \"access_contestations\" SET \"restore_applied_at\"";
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (c, subject, group, reviewer, state, _audit) =
        one_group_to_give_back(app, &mut conn, "ovl_last").await;
    let mut groups = crate::common::RowHold::lock_table(app, "user_groups").await;
    let decide = svc::overturn_contestation(&state, c.uuid, reviewer, "justified");
    let (outcome, ()) = tokio::join!(decide, async {
        groups.wait_for_waiter("INSERT INTO \"user_groups\"").await;
        let mut row = crate::common::RowHold::take(app, "access_contestations", c.id).await;
        groups.commit().await;
        row.cancel_waiter(NOTES).await;
        row.commit().await;
    });
    let outcome = outcome.expect("the overturn is made");
    assert_eq!(outcome.restored.len(), 1);
    assert!(outcome.not_restored.is_empty());
    assert!(outcome.row.restore_applied_at.is_some());
    assert!(member_of(app, subject, group).await);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let noted: Option<chrono::DateTime<chrono::Utc>> = access_contestations::table
            .filter(access_contestations::id.eq(c.id))
            .select(access_contestations::restore_applied_at)
            .first(&mut conn)
            .await
            .unwrap();
        if noted.is_some() {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "never written");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    test_db::cleanup(&mut conn).await;
}

/// The person who gets the group back cannot be read: no line could name
/// them, so nothing is given back, and the page names the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_overturn_that_cannot_name_its_people_restores_nothing() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let (c, subject, group, reviewer, state, audit) =
        one_group_to_give_back(app, &mut conn, "ovl_who").await;
    // The table is locked right behind the decision, which waits for the
    // check of its reviewer: the next reading of a user waits in turn.
    let mut key = crate::common::RowHold::take_key(app, "users", reviewer).await;
    let decide = svc::overturn_contestation(&state, c.uuid, reviewer, "justified");
    let (outcome, ()) = tokio::join!(decide, async {
        key.wait_for_waiter("UPDATE \"access_contestations\"").await;
        let release = async {
            key.wait_for_waiter("LOCK TABLE users").await;
            key.commit().await;
        };
        let lock = crate::common::RowHold::lock_table(app, "users");
        let (mut users, ()) = tokio::join!(lock, release);
        users
            .cancel_waiter("SELECT \"users\".\"uuid\" FROM \"users\"")
            .await;
        users.commit().await;
    });
    let outcome = outcome.unwrap();
    assert!(outcome.restored.is_empty());
    assert_eq!(outcome.not_restored.len(), 1);
    assert!(outcome.row.restore_applied_at.is_none());
    assert!(!member_of(app, subject, group).await);
    let added = AuditEventType::GroupMemberAdded;
    assert!(!audit.lock().unwrap().iter().any(|(t, _)| *t == added));
    test_db::cleanup(&mut conn).await;
}
