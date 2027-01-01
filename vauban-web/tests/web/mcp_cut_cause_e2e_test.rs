//! E2E -- a cut of MCP visits always has its cause in the audit log and its
//! author on the visit, even when the answer that caused it is lost; and a
//! right taken away while a visit opens never reaches it.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum_test::TestServer;
use chrono::Utc;
use diesel::{ExpressionMethods, JoinOnDsl, QueryDsl};
use diesel_async::RunQueryDsl;
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use serial_test::serial;
use shared::ipc::IpcChannel;
use shared::messages::{AccessRequest, AuditEventType, Message};
use uuid::Uuid;
use vauban_web::db::DbConnection;
use vauban_web::error::AppError;
use vauban_web::ipc::ProxyMcpClient;
use vauban_web::schema::{access_rules, api_keys, asset_groups, user_groups, vauban_groups};
use vauban_web::services::mcp_change::change;
use vauban_web::services::mcp_session::{ENDED_WHILE_OPENING, open_on_proxy};

use crate::common::{
    TestApp, build_test_router, fake_audit, fake_audit_deciding, flash_of, test_db,
};
use crate::fixtures::{create_test_session_with_uuid, create_test_user, unique_name};
use crate::web::mcp_gaps_e2e_test::{MockProxy, grant, load, mcp_asset, terminates};
use crate::web::mcp_handler_paths_e2e_test::access_losing;
use crate::web::mcp_lost_answer_e2e_test::{Lost, Relay};
use crate::web::mcp_rule_audit_e2e_test::{lines, lines_once, post};
use crate::web::mcp_visits_end_e2e_test::{Three, three_visits};

const SOON: Duration = Duration::from_secs(10);

/// The asset group of a rule.
async fn asset_group_of(conn: &mut DbConnection, rule: Uuid) -> Uuid {
    access_rules::table
        .inner_join(asset_groups::table.on(asset_groups::id.eq(access_rules::asset_group_id)))
        .filter(access_rules::uuid.eq(rule))
        .select(asset_groups::uuid)
        .first(conn)
        .await
        .unwrap()
}

/// What becomes of a request to vauban-access in a test.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Answer {
    /// Done, and the answer is lost.
    Lost,
    /// The same, and nothing can be read again.
    LostThenDeaf,
    /// Refused, nothing done.
    Refused,
}

/// Attack: an administrator adds an MCP server to a group whose rule takes
/// the last tool of an open visit, and the answer of the database is lost.
/// The cut is theirs: they can review no contestation of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_join_cut_short_keeps_its_author() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = three_visits(app, "cc_join").await;
    let other = mcp_asset(&mut conn, &["echo"]).await;
    let narrow = grant(&mut conn, t.users[0].user.id, &other, &[], &[], false).await;
    let group = asset_group_of(&mut conn, narrow).await;
    let mut state = MockProxy::spawn(None, None).state(app);
    state.config.assets.allow_multiple_groups_per_asset = true;
    let _log = fake_audit(&mut state, true);
    let relay = Relay::before(
        &mut state,
        // One transaction: its end is the answer that counts.
        "COMMIT",
        Lost::Answer,
    )
    .await;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let asset = t.asset.uuid.to_string();
    let path = format!("/assets/manage/groups/{group}/add-asset");
    let form = [("asset_uuids", asset.as_str())];
    flash_of(&post(app, &server, &t.admin, &path, &form).await);
    relay.assert_lost("the join");
    let cut = load(&mut conn, t.visits[0].1).await;
    assert_eq!(cut.status, "terminated");
    assert_eq!(cut.decision_by_id, Some(t.admin.user.id));
    assert_eq!(load(&mut conn, t.visits[1].1).await.status, "active");
    test_db::cleanup(&mut conn).await;
}

/// Attack: vauban-access takes a member out of a group and its answer is
/// lost. The log names who asked for it, as made or as unknown, and the page
/// says the same; a refusal is corrected. So it is for a group whatever its
/// rules grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_removal_whose_answer_is_lost_names_its_author() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for (answer, is_mcp, says) in [
        (Answer::Lost, true, "Member removed successfully"),
        (
            Answer::LostThenDeaf,
            true,
            "the member may have been removed",
        ),
        (Answer::Refused, true, "Failed to remove member"),
        (Answer::Lost, false, "Member removed successfully"),
    ] {
        let t = three_visits(app, "cc_leave").await;
        if !is_mcp {
            diesel::update(access_rules::table.filter(access_rules::uuid.eq(t.rule)))
                .set((
                    access_rules::allowed_protocols.eq(vec![Some("ssh")]),
                    access_rules::mcp_allowed_tools.eq(None::<Vec<Option<String>>>),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        let mut state = MockProxy::spawn(None, None).state(app);
        let log = fake_audit(&mut state, true);
        let is_removal = |r: &AccessRequest| matches!(r, AccessRequest::RemoveGroupMember { .. });
        state.access_client = access_losing(
            app,
            move |r| answer != Answer::Refused && is_removal(r),
            move |r| match r {
                AccessRequest::ListUserGroups { .. } => answer == Answer::LostThenDeaf,
                r => answer == Answer::Refused && is_removal(r),
            },
        );
        let server = TestServer::new(build_test_router(state)).unwrap();
        let member = t.users[0].user.uuid;
        let path = format!("/accounts/groups/{}/members/{member}/remove", t.group);
        let said = flash_of(&post(app, &server, &t.admin, &path, &[]).await);
        assert!(said.contains(says), "{answer:?}: {said}");
        let line = json!({"group": t.group, "member": member});
        let mut wanted = vec![line.clone()];
        let mut said_after = line;
        match answer {
            Answer::Lost => {}
            Answer::LostThenDeaf => {
                said_after["applied"] = Value::Null;
                said_after["reason"] = "outcome_unknown".into();
                wanted.push(said_after);
            }
            Answer::Refused => {
                said_after["applied"] = false.into();
                said_after["reason"] = "not_written".into();
                wanted.push(said_after);
            }
        }
        let removed = AuditEventType::GroupMemberRemoved;
        assert_eq!(
            lines_once(&log, removed, wanted.len()).await,
            wanted,
            "{answer:?}"
        );
        let cut = load(&mut conn, t.visits[0].1).await;
        if answer == Answer::Refused {
            assert_eq!(cut.status, "active");
        } else {
            assert_eq!(cut.status, "terminated");
            assert_eq!(cut.decision_by_id, Some(t.admin.user.id));
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a group that holds an MCP rule is deleted and the answer is lost.
/// The log names who deleted it, as made or as unknown, never "failed".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_group_deletion_whose_answer_is_lost_names_its_author() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for of_assets in [false, true] {
        for answer in [Answer::Lost, Answer::LostThenDeaf, Answer::Refused] {
            let t = three_visits(app, "cc_group").await;
            let group = if of_assets {
                asset_group_of(&mut conn, t.rule).await
            } else {
                // Only an empty group can go.
                let id: i32 = vauban_groups::table
                    .filter(vauban_groups::uuid.eq(t.group))
                    .select(vauban_groups::id)
                    .first(&mut conn)
                    .await
                    .unwrap();
                diesel::delete(user_groups::table.filter(user_groups::group_id.eq(id)))
                    .execute(&mut conn)
                    .await
                    .unwrap();
                t.group
            };
            let mut state = MockProxy::spawn(None, None).state(app);
            let log = fake_audit(&mut state, true);
            let is_deletion = |r: &AccessRequest| {
                matches!(
                    r,
                    AccessRequest::DeleteVaubanGroup { .. }
                        | AccessRequest::DeleteAssetGroup { .. }
                )
            };
            let asked = Arc::new(AtomicBool::new(false));
            let seen = Arc::clone(&asked);
            state.access_client = access_losing(
                app,
                move |r| answer != Answer::Refused && is_deletion(r),
                move |r| match r {
                    r if is_deletion(r) => {
                        AtomicBool::store(&seen, true, Ordering::SeqCst);
                        answer == Answer::Refused
                    }
                    AccessRequest::GetVaubanGroup { .. } | AccessRequest::GetAssetGroup { .. } => {
                        answer == Answer::LostThenDeaf && AtomicBool::load(&seen, Ordering::SeqCst)
                    }
                    _ => false,
                },
            );
            let server = TestServer::new(build_test_router(state)).unwrap();
            let (path, of, failed) = if of_assets {
                (
                    format!("/assets/manage/groups/{group}/delete"),
                    AuditEventType::AssetGroupDeleted,
                    "Failed to delete asset group",
                )
            } else {
                (
                    format!("/accounts/groups/{group}/delete"),
                    AuditEventType::GroupDeleted,
                    "Failed to delete group",
                )
            };
            let said = flash_of(&post(app, &server, &t.admin, &path, &[]).await);
            assert!(AtomicBool::load(&asked, Ordering::SeqCst));
            let says = match answer {
                Answer::Lost => "deleted successfully",
                Answer::LostThenDeaf => "the group may have been deleted",
                Answer::Refused => failed,
            };
            assert!(said.contains(says), "{of_assets} {answer:?}: {said}");
            // Announced, and corrected when it was not made or nobody knows.
            let wanted = 1 + usize::from(answer != Answer::Lost);
            let told = lines_once(&log, of, wanted).await;
            assert_eq!(told.len(), wanted, "{of_assets} {answer:?}: {told:?}");
            let key = if of_assets { "asset_group" } else { "group" };
            assert!(told.iter().all(|line| line[key] == json!(group)));
            assert!(told[0].get("applied").is_none());
            let after = match answer {
                Answer::Lost => None,
                Answer::LostThenDeaf => Some(Value::Null),
                Answer::Refused => Some(Value::Bool(false)),
            };
            assert_eq!(told.get(1).map(|line| line["applied"].clone()), after);
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a key is revoked while the audit refuses its line: nothing is done.
/// Or the database loses its answer: the visits of the key end, and the log
/// says who revoked it and what it ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_key_revocation_always_reaches_the_log() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for lost in [
        None,
        Some(Lost::Answer),
        Some(Lost::AnswerThenAll),
        Some(Lost::Statement),
    ] {
        let t = three_visits(app, "cc_key").await;
        let owner = &t.users[0];
        let key: Uuid = api_keys::table
            .filter(api_keys::user_id.eq(owner.user.id))
            .select(api_keys::uuid)
            .first(&mut conn)
            .await
            .unwrap();
        diesel::update(vauban_web::schema::proxy_sessions::table.find(t.visits[0].0))
            .set(vauban_web::schema::proxy_sessions::metadata.eq(json!({"api_key_id": key})))
            .execute(&mut conn)
            .await
            .unwrap();
        let mut state = MockProxy::spawn(None, None).state(app);
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let log = fake_audit_deciding(&mut state, move |of, _| {
            *of != AuditEventType::ApiKeyRevoked
                || AtomicUsize::fetch_add(&count, 1, Ordering::SeqCst) > 0
                || lost.is_some()
        });
        let relay = match lost {
            Some(lost) => Some(Relay::before(&mut state, "UPDATE \"api_keys\"", lost).await),
            None => None,
        };
        let server = TestServer::new(build_test_router(state)).unwrap();
        let path = format!("/accounts/apikeys/{key}/revoke");
        let answer = post(app, &server, owner, &path, &[]).await;
        if let Some(relay) = relay {
            relay.assert_lost("the revocation");
        }
        let revoked = AuditEventType::ApiKeyRevoked;
        let status = answer.status_code().as_u16();
        match lost {
            // The audit refused the announcement: the key stays, and the
            // visit with it.
            None => {
                assert_eq!(status, 503, "{}", answer.text());
                assert_eq!(load(&mut conn, t.visits[0].1).await.status, "active");
                let is_active: bool = api_keys::table
                    .filter(api_keys::uuid.eq(key))
                    .select(api_keys::is_active)
                    .first(&mut conn)
                    .await
                    .unwrap();
                assert!(is_active);
            }
            Some(Lost::Answer) => {
                assert_eq!(status, 200, "{lost:?}");
                let cut = load(&mut conn, t.visits[0].1).await;
                assert_eq!(cut.termination_reason.as_deref(), Some("api_key_inactive"));
                assert_eq!(cut.decision_by_id, Some(owner.user.id));
                // Announced, then what it ended.
                let wanted = 2;
                let limit = Instant::now() + SOON;
                while lines(&log, revoked).len() < wanted {
                    assert!(Instant::now() < limit, "{lost:?}: never in the log");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let told = lines(&log, revoked);
                assert!(told.iter().all(|line| line["api_key_id"] == json!(key)));
                assert_eq!(told[1]["mcp_sessions_terminated"], 1);
            }
            Some(Lost::AnswerThenAll) => {
                assert_eq!(status, 503);
                assert!(answer.text().contains("the key may have been revoked"));
                let doubt = json!({
                    "api_key_id": key, "action": "revoked",
                    "applied": null, "reason": "outcome_unknown",
                });
                assert_eq!(lines_once(&log, revoked, 2).await[1..], [doubt]);
            }
            Some(_) => {
                assert_eq!(status, 500);
                let told = lines_once(&log, revoked, 2).await;
                assert_eq!(told[1]["applied"], false, "{told:?}");
                assert_eq!(load(&mut conn, t.visits[0].1).await.status, "active");
            }
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the proxy opens the visit, then stops before it is told the rights
/// as they are now. Nobody gets the ticket, and the visit is ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_open_whose_rights_cannot_be_sent_gives_no_ticket() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("cc_gone")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let (_, own) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    let opened = Arc::new(AtomicBool::new(false));
    let (gone, is_gone) = std::sync::mpsc::channel::<()>();
    let says_opened = Arc::clone(&opened);
    std::thread::spawn(move || {
        while let Ok(msg) = peer.recv() {
            if let Message::McpSessionOpen {
                request_id,
                session_id,
                ..
            } = msg
            {
                AtomicBool::store(&says_opened, true, Ordering::SeqCst);
                let answer = Message::McpSessionOpened {
                    request_id,
                    session_id,
                    success: true,
                    error: None,
                };
                peer.send(&answer).unwrap();
                break;
            }
        }
        drop(peer);
        let _ = gone.send(());
    });
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(client);
    // The rights are read again only once the proxy is gone.
    state.access_client = access_losing(
        app,
        |_| false,
        move |r| {
            if matches!(r, AccessRequest::ComputeMcpEffectiveTools { .. })
                && AtomicBool::load(&opened, Ordering::SeqCst)
            {
                let _ = is_gone.recv_timeout(SOON);
            }
            false
        },
    );
    let refused = open_on_proxy(
        &state,
        &user.user.uuid.to_string(),
        None,
        &asset,
        own,
        Utc::now() + chrono::Duration::hours(1),
        "the proxy stops as it opens",
        Utc::now(),
        true,
    )
    .await
    .expect_err("a ticket was given");
    assert!(
        matches!(&refused, AppError::Conflict(said) if said == ENDED_WHILE_OPENING),
        "{refused:?}"
    );
    let row = load(&mut conn, own).await;
    assert_eq!(row.status, "terminated");
    assert_eq!(
        row.termination_reason.as_deref(),
        Some("open_not_confirmed")
    );
    test_db::cleanup(&mut conn).await;
}

/// Attack: a tool is taken away while the proxy opens the visit, which it
/// did not know when it was told. The visit never keeps it; with no tool
/// left, or rights that cannot be read, nobody gets the ticket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_tool_taken_away_while_a_visit_opens_is_not_in_it() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for (left, deaf) in [(vec!["echo"], false), (vec![], false), (vec!["echo"], true)] {
        test_db::cleanup(&mut conn).await;
        let user = create_test_user(&mut conn, &app.auth_service, &unique_name("cc_open")).await;
        let asset = mcp_asset(&mut conn, &["echo", "erase"]).await;
        let rule = grant(
            &mut conn,
            user.user.id,
            &asset,
            &["echo", "erase"],
            &[],
            false,
        )
        .await;
        let (_, own) =
            create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
        let (proxy, mut opening, go) = MockProxy::spawn_held();
        let mut state = proxy.state(app);
        let is_deaf = Arc::new(AtomicBool::new(false));
        let now_deaf = Arc::clone(&is_deaf);
        state.access_client = access_losing(
            app,
            |_| false,
            move |r| {
                matches!(r, AccessRequest::ComputeMcpEffectiveTools { .. })
                    && AtomicBool::load(&now_deaf, Ordering::SeqCst)
            },
        );
        let id = user.user.uuid.to_string();
        let open = open_on_proxy(
            &state,
            &id,
            None,
            &asset,
            own,
            Utc::now() + chrono::Duration::hours(1),
            "a tool goes while it opens",
            Utc::now(),
            true,
        );
        let take = async {
            opening.recv().await.unwrap();
            let tools: Vec<Option<String>> = left.iter().map(|t| Some(t.to_string())).collect();
            diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
                .set(access_rules::mcp_allowed_tools.eq(tools))
                .execute(&mut conn)
                .await
                .unwrap();
            AtomicBool::store(&is_deaf, deaf, Ordering::SeqCst);
            go.send(()).unwrap();
        };
        let (opened, ()) = tokio::join!(open, take);
        let received = proxy.received().await;
        let sent: Vec<Vec<String>> = received
            .iter()
            .filter_map(|m| match m {
                Message::McpSessionUpdate { allowed_tools, .. } => allowed_tools.clone(),
                _ => None,
            })
            .collect();
        let row = load(&mut conn, own).await;
        if !left.is_empty() && !deaf {
            opened.unwrap();
            assert_eq!(sent, [["echo".to_string()]]);
            assert_eq!(row.status, "active");
            continue;
        }
        let refused = opened.expect_err("a ticket was given");
        assert!(
            matches!(&refused, AppError::Conflict(said) if said == ENDED_WHILE_OPENING),
            "{refused:?}"
        );
        let why = if deaf {
            "open_not_confirmed"
        } else {
            "no_tools_granted"
        };
        assert_eq!(row.status, "terminated");
        assert_eq!(row.termination_reason.as_deref(), Some(why));
        let told = terminates(&received);
        assert!(told.contains(&(own.to_string(), why.into())), "{told:?}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a rule is deleted, its answer is lost, nothing can be read again,
/// and the audit takes its time. Its visits end without waiting for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_doubt_the_audit_is_slow_to_note_delays_no_cut() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = three_visits(app, "cc_doubt").await;
    let mut state = MockProxy::spawn(None, None).state(app);
    let (noted, mut doubts) = tokio::sync::mpsc::unbounded_channel();
    let (go, held) = std::sync::mpsc::channel::<()>();
    let _log = fake_audit_deciding(&mut state, move |_, details| {
        if details.contains("outcome_unknown") {
            let _ = noted.send(());
            let _ = held.recv();
        }
        true
    });
    let gone = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&gone);
    state.access_client = access_losing(
        app,
        |r| matches!(r, AccessRequest::DeleteAccessRule { .. }),
        move |r| match r {
            AccessRequest::DeleteAccessRule { .. } => {
                AtomicBool::store(&seen, true, Ordering::SeqCst);
                false
            }
            AccessRequest::GetAccessRule { .. } => AtomicBool::load(&seen, Ordering::SeqCst),
            _ => false,
        },
    );
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/sessions/mcp/access/{}/delete", t.rule);
    let ends = async {
        tokio::time::timeout(SOON, doubts.recv())
            .await
            .expect("no doubt was noted");
        // Less than the time a confirmation is waited for.
        let limit = Instant::now() + Duration::from_secs(2);
        for (_, visit) in &t.visits {
            while load(&mut conn, *visit).await.status != "terminated" {
                assert!(Instant::now() < limit, "the cut waits for the audit");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        drop(go);
    };
    let (answer, ()) = tokio::join!(post(app, &server, &t.admin, &path, &[]), ends);
    flash_of(&answer);
    test_db::cleanup(&mut conn).await;
}

/// The authors of a cut, as a contestation reads them.
async fn cut_by(conn: &mut DbConnection, visit: Uuid) -> (String, Option<String>, Option<i32>) {
    let row = load(conn, visit).await;
    (row.status, row.termination_reason, row.decision_by_id)
}

/// Attack: an administrator moves a server, and the background check finds
/// its visit before they end it. The check leaves it to them: the cut is
/// theirs. A change that ends without a cut leaves no visit open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_the_check_never_takes_a_cut_from_its_author() {
    use vauban_web::services::mcp_recheck::run_once;
    use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for ends_them in [true, false] {
        let t = three_visits(app, "cc_race").await;
        let state = MockProxy::spawn(None, None).state(app);
        let by = Some(t.admin.user.id);
        change(async {
            diesel::delete(access_rules::table.filter(access_rules::uuid.eq(t.rule)))
                .execute(&mut conn)
                .await
                .unwrap();
            let check = state.clone();
            // The background check, on its own task.
            tokio::spawn(async move {
                recheck_tick(&check, &mut FailureTracker::default()).await;
                run_once(&check).await;
            })
            .await
            .unwrap();
            for (_, visit) in &t.visits {
                assert_eq!(cut_by(&mut conn, *visit).await.0, "active");
            }
            if ends_them {
                vauban_web::services::session_termination::end_visits_on_reconfigured_asset(
                    &state, t.asset.id, by,
                )
                .await;
            }
        })
        .await;
        let limit = Instant::now() + SOON;
        for (_, visit) in &t.visits {
            while cut_by(&mut conn, *visit).await.0 != "terminated" {
                assert!(Instant::now() < limit, "nobody looked again");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let (_, why, author) = cut_by(&mut conn, *visit).await;
            assert_eq!(author, by.filter(|_| ends_them), "{why:?}");
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the database refuses to list the visits an administrator's change
/// closes. They are asked for again, and end as that person's decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_cut_the_database_refused_keeps_its_author() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for of_the_asset in [true, false] {
        let t = three_visits(app, "cc_refused").await;
        let mut state = MockProxy::spawn(None, None).state(app);
        let by = Some(t.admin.user.id);
        let ended = if of_the_asset { 3 } else { 1 };
        let relay = if of_the_asset {
            Relay::before(
                &mut state,
                "\"proxy_sessions\".\"asset_id\" = ",
                Lost::Statement,
            )
            .await
        } else {
            // No tool is left to the first visit.
            let user = t.users[0].user.id;
            grant(&mut conn, user, &t.asset, &[], &[], false).await;
            Relay::before(
                &mut state,
                "\"proxy_sessions\".\"metadata\" FROM",
                Lost::Statement,
            )
            .await
        };
        if of_the_asset {
            vauban_web::services::session_termination::end_visits_on_reconfigured_asset(
                &state, t.asset.id, by,
            )
            .await;
        } else {
            vauban_web::services::mcp_recheck::notify_policy_changed(&state, by).await;
        }
        relay.assert_lost("the list of the visits");
        let limit = Instant::now() + SOON;
        for (_, visit) in &t.visits[..ended] {
            while cut_by(&mut conn, *visit).await.0 != "terminated" {
                assert!(Instant::now() < limit, "never asked again");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(cut_by(&mut conn, *visit).await.2, by);
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a member is taken out of a group while another administrator's
/// change goes on. The visit is over when the page answers, as the removal's
/// own: its author, and the group an overturn gives back. So it is when the
/// database first refuses to end it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_removal_never_leaves_its_visit_to_another_change() {
    use crate::web::mcp_refused_steps_e2e_test::refusing_visit;
    use vauban_web::services::access_decision::{
        GroupRemoval, REMOVAL_CUT_REASONS, during_group_removal, stamp_live_mcp_source_group,
    };
    use vauban_web::services::mcp_recheck::notify_policy_changed;
    use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = three_visits(app, "cc_other").await;
    let mut state = MockProxy::spawn(None, None).state(app);
    let _log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state.clone())).unwrap();
    let by = Some(t.admin.user.id);
    let path = |i: usize| {
        let member = t.users[i].user.uuid;
        format!("/accounts/groups/{}/members/{member}/remove", t.group)
    };
    let (go_on, until) = tokio::sync::oneshot::channel::<()>();
    let underway = tokio::spawn(change(until));
    let said = flash_of(&post(app, &server, &t.admin, &path(0), &[]).await);
    assert!(said.contains("Member removed successfully"), "{said}");
    let cut = load(&mut conn, t.visits[0].1).await;
    go_on.send(()).unwrap();
    underway.await.unwrap().unwrap();
    assert_eq!(cut.status, "terminated");
    assert_eq!(cut.decision_by_id, by);
    assert!(cut.decision_source_group_id.is_some(), "for an overturn");
    assert_eq!(load(&mut conn, t.visits[1].1).await.status, "active");

    // The background check looks right after the write, before its pass.
    let third = t.users[2].user.id;
    let (check, tests) = (state.clone(), tokio::runtime::Handle::current());
    let mut beside = state.clone();
    beside.access_client = access_losing(
        app,
        |_| false,
        move |r| {
            if matches!(r, AccessRequest::RemoveGroupMember { .. }) {
                let (done, looked) = std::sync::mpsc::channel();
                let check = check.clone();
                tests.spawn(async move {
                    let mut conn = check.db_pool.get().await.unwrap();
                    let of = user_groups::table.filter(user_groups::user_id.eq(third));
                    diesel::delete(of).execute(&mut conn).await.unwrap();
                    drop(conn);
                    recheck_tick(&check, &mut FailureTracker::default()).await;
                    done.send(()).unwrap();
                });
                looked.recv_timeout(SOON).unwrap();
            }
            false
        },
    );
    let _log = fake_audit(&mut beside, true);
    let server = TestServer::new(build_test_router(beside)).unwrap();
    let _ = post(app, &server, &t.admin, &path(2), &[]).await;
    let cut = load(&mut conn, t.visits[2].1).await;
    assert_eq!(cut.status, "terminated");
    assert_eq!(cut.decision_by_id, by);
    assert!(cut.decision_source_group_id.is_some(), "for an overturn");

    // The database refuses both halves of the pass to end the next one.
    let member = t.users[1].user.id;
    let group: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(t.group))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    stamp_live_mcp_source_group(&state, member, group, by).await;
    let of = user_groups::table.filter(user_groups::user_id.eq(member));
    diesel::delete(of).execute(&mut conn).await.unwrap();
    let removal = GroupRemoval {
        user_id: member,
        group_ids: vec![group],
        reasons: REMOVAL_CUT_REASONS,
    };
    let pass = during_group_removal(removal, notify_policy_changed(&state, by));
    refusing_visit(app, t.visits[1].0, 2, pass).await;
    let limit = Instant::now() + SOON;
    while cut_by(&mut conn, t.visits[1].1).await.0 != "terminated" {
        assert!(Instant::now() < limit, "never tried again");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let cut = load(&mut conn, t.visits[1].1).await;
    assert_eq!(cut.decision_by_id, by);
    assert_eq!(cut.decision_source_group_id, Some(group), "for an overturn");
    test_db::cleanup(&mut conn).await;
}

/// Attack: a mission drift takes its user out of a group while an
/// administrator's change goes on. Their other visit ends with the sanction,
/// and keeps the group for an overturn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_drift_never_leaves_the_other_visit_to_a_change() {
    use crate::web::mcp_drift_iam_e2e_test::{drift_through, seed_rule};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let user = fx.subject.user.id;
    let (_, other) =
        create_test_session_with_uuid(&mut conn, user, fx.asset_id, "mcp", "active").await;
    let mut state = MockProxy::spawn(None, None).state(app);
    let _log = fake_audit(&mut state, true);
    let (go_on, until) = tokio::sync::oneshot::channel::<()>();
    let underway = tokio::spawn(change(until));
    let (_, done) = drift_through(&state, &mut conn, &fx, json!({}), None).await;
    done.unwrap();
    let cut = load(&mut conn, other).await;
    go_on.send(()).unwrap();
    underway.await.unwrap().unwrap();
    assert_eq!(cut.status, "terminated", "left to the change");
    assert_eq!(cut.decision_source_group_id, Some(fx.ug_id));
    test_db::cleanup(&mut conn).await;
}

/// The rule of `t` now asks for MFA, which its visits were opened without.
async fn ask_for_mfa(conn: &mut DbConnection, t: &Three) {
    use vauban_web::schema::proxy_sessions as p;
    let ids: Vec<i32> = t.visits.iter().map(|(id, _)| *id).collect();
    diesel::update(p::table.filter(p::id.eq_any(ids)))
        .set(p::metadata.eq(json!({"mcp_rule_asks": {"mfa": false, "approval": false}})))
        .execute(conn)
        .await
        .unwrap();
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(t.rule)))
        .set(access_rules::require_mfa.eq(true))
        .execute(conn)
        .await
        .unwrap();
}

/// Attack: a rule comes to ask for MFA while changes follow one another. The
/// background check leaves the visits to them once, then ends them itself:
/// no visit goes on without MFA until its own end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_changes_one_after_another_keep_no_visit_without_mfa() {
    use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = three_visits(app, "cc_mfa").await;
    ask_for_mfa(&mut conn, &t).await;
    let state = MockProxy::spawn(None, None).state(app);
    let check = state.clone();
    change(async move {
        // The background check, on its own task.
        let tick = async move { recheck_tick(&check, &mut FailureTracker::default()).await };
        let (cut, ..) = tokio::spawn(tick).await.unwrap();
        assert_eq!(cut, 0, "left to the change");
    })
    .await;
    let limit = Instant::now() + SOON;
    for (_, visit) in &t.visits {
        while cut_by(&mut conn, *visit).await.0 != "terminated" {
            assert!(Instant::now() < limit, "nobody looked again");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let why = cut_by(&mut conn, *visit).await.1;
        assert_eq!(why.as_deref(), Some("mfa_now_required"));
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a rule gets shorter than its visits are old, and the background
/// check finds them before the change ends them. They do not end as over in
/// time, with nobody's name: the cut is the administrator's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_shortened_rule_is_never_a_natural_end() {
    use crate::web::mcp_refused_steps_e2e_test::refusing_visit;
    use vauban_web::schema::proxy_sessions as p;
    use vauban_web::services::mcp_recheck::{notify_policy_changed, run_once};
    use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = three_visits(app, "cc_short").await;
    let visits: Vec<i32> = t.visits.iter().map(|(id, _)| *id).collect();
    diesel::update(p::table.filter(p::id.eq_any(visits)))
        .set(p::connected_at.eq(Utc::now() - chrono::Duration::hours(2)))
        .execute(&mut conn)
        .await
        .unwrap();
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let by = Some(t.admin.user.id);
    change(async {
        diesel::update(access_rules::table.filter(access_rules::uuid.eq(t.rule)))
            .set(access_rules::max_session_duration.eq(600))
            .execute(&mut conn)
            .await
            .unwrap();
        let check = state.clone();
        let look = async move {
            recheck_tick(&check, &mut FailureTracker::default()).await;
            run_once(&check).await;
        };
        tokio::spawn(look).await.unwrap();
        for (_, visit) in &t.visits {
            assert_eq!(cut_by(&mut conn, *visit).await.0, "active");
        }
        // The database refuses its first cut, in both halves of the pass.
        let pass = notify_policy_changed(&state, by);
        refusing_visit(app, t.visits[0].0, 1, pass).await;
    })
    .await;
    let limit = Instant::now() + SOON;
    while cut_by(&mut conn, t.visits[0].1).await.0 != "terminated" {
        assert!(Instant::now() < limit, "never tried again");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let told = proxy.received().await;
    let ends = |m: &Message| {
        matches!(
            m,
            Message::McpSessionUpdate {
                expires_at: Some(_),
                ..
            }
        )
    };
    assert!(!told.iter().any(ends), "the proxy ends them itself");
    for (_, visit) in &t.visits {
        let (status, why, author) = cut_by(&mut conn, *visit).await;
        assert_eq!(status, "terminated");
        assert_eq!(why.as_deref(), Some("duration_reduced"));
        assert_eq!(author, by);
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: an administrator's change makes MFA required, and the database
/// refuses the half of the pass that looks for it. It is run again: the cut
/// has its author.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_refused_look_for_mfa_keeps_its_author() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = three_visits(app, "cc_half").await;
    ask_for_mfa(&mut conn, &t).await;
    let by = Some(t.admin.user.id);
    let mut state = MockProxy::spawn(None, None).state(app);
    let half = "\"assets\".\"deleted_at\" IS NULL";
    let relay = Relay::before(&mut state, half, Lost::Statement).await;
    vauban_web::services::mcp_recheck::notify_policy_changed(&state, by).await;
    relay.assert_lost("the list of the sessions");
    let limit = Instant::now() + SOON;
    for (_, visit) in &t.visits {
        while cut_by(&mut conn, *visit).await.0 != "terminated" {
            assert!(Instant::now() < limit, "never run again");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (_, why, author) = cut_by(&mut conn, *visit).await;
        assert_eq!(why.as_deref(), Some("mfa_now_required"));
        assert_eq!(author, by);
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: an administrator takes a rule away, and the pass of another one,
/// or of nobody, ends its visits first. The first is noted as an author too,
/// and cannot judge a contestation of the cut. A visit cut before their
/// change, or whose time was over, is not theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_cut_another_pass_makes_keeps_its_real_author() {
    use vauban_web::schema::proxy_sessions as p;
    use vauban_web::services::access_contestation::decision_authors_of;
    use vauban_web::services::mcp_recheck::notify_policy_changed;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for by_somebody in [true, false] {
        for by_a_list in [false, true] {
            let t = three_visits(app, "cc_two").await;
            let (first, other) = (t.admin.user.id, t.users[2].user.id);
            // Somebody whose change, underway too, took nothing away.
            let busy = t.users[1].user.id;
            let state = MockProxy::spawn(None, None).state(app);
            // Cut before the change, for the same reason.
            diesel::update(p::table.find(t.visits[2].0))
                .set((
                    p::status.eq("terminated"),
                    p::termination_reason.eq("access_revoked"),
                    p::disconnected_at.eq(Utc::now() - chrono::Duration::seconds(1)),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
            // Its time is over.
            diesel::update(p::table.find(t.visits[1].0))
                .set(p::expires_at.eq(Utc::now() - chrono::Duration::seconds(1)))
                .execute(&mut conn)
                .await
                .unwrap();
            let theirs = by_somebody.then_some(other);
            change(async {
                diesel::delete(access_rules::table.filter(access_rules::uuid.eq(t.rule)))
                    .execute(&mut conn)
                    .await
                    .unwrap();
                let pass = state.clone();
                let pass = async move { change(notify_policy_changed(&pass, theirs)).await };
                let unrelated = state.clone();
                let unrelated = change(async move {
                    tokio::spawn(pass).await.unwrap();
                    notify_policy_changed(&unrelated, Some(busy)).await;
                });
                tokio::spawn(unrelated).await.unwrap();
                if by_a_list {
                    vauban_web::services::session_termination::end_visits_on_reconfigured_asset(
                        &state,
                        t.asset.id,
                        Some(first),
                    )
                    .await;
                } else {
                    notify_policy_changed(&state, Some(first)).await;
                }
            })
            .await;
            let cut = load(&mut conn, t.visits[0].1).await;
            assert_eq!(cut.termination_reason.as_deref(), Some("access_revoked"));
            assert_eq!(cut.decision_by_id, theirs);
            let authors = decision_authors_of(&state, t.visits[0].1).await;
            assert!(authors.contains(&first), "{authors:?}");
            assert!(authors.contains(&busy), "{authors:?}");
            for (_, visit) in &t.visits[1..] {
                let cut = load(&mut conn, *visit).await;
                assert_eq!(cut.status, "terminated");
                let authors = decision_authors_of(&state, *visit).await;
                assert!(!authors.contains(&first), "{authors:?}");
            }
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the same, and the database refuses the note of the first
/// administrator. It is asked again until it is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_author_the_database_refused_is_noted_later() {
    use vauban_web::services::access_contestation::decision_authors_of;
    use vauban_web::services::mcp_recheck::notify_policy_changed;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = three_visits(app, "cc_note").await;
    let (first, other) = (t.admin.user.id, t.users[2].user.id);
    let mut state = MockProxy::spawn(None, None).state(app);
    let theirs = state.clone();
    let relay = Relay::before(&mut state, "COALESCE(metadata->", Lost::Statement).await;
    change(async {
        diesel::delete(access_rules::table.filter(access_rules::uuid.eq(t.rule)))
            .execute(&mut conn)
            .await
            .unwrap();
        let pass = change(async move { notify_policy_changed(&theirs, Some(other)).await });
        tokio::spawn(pass).await.unwrap();
        vauban_web::services::session_termination::end_visits_on_reconfigured_asset(
            &state,
            t.asset.id,
            Some(first),
        )
        .await;
    })
    .await;
    relay.assert_lost("the note of the author");
    let limit = Instant::now() + SOON;
    for (_, visit) in &t.visits {
        while !decision_authors_of(&state, *visit).await.contains(&first) {
            assert!(Instant::now() < limit, "never noted");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(cut_by(&mut conn, *visit).await.2, Some(other));
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: somebody asks to revoke a key that is not theirs and is revoked
/// already, and the answer is lost. The log never says they revoked it, and
/// its visits do not end as their decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_lost_revocation_of_anothers_key_is_not_theirs() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = three_visits(app, "cc_anothers").await;
    let mine = api_keys::table.filter(api_keys::user_id.eq(t.users[0].user.id));
    let key: Uuid = mine.select(api_keys::uuid).first(&mut conn).await.unwrap();
    diesel::update(api_keys::table.filter(api_keys::uuid.eq(key)))
        .set(api_keys::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = MockProxy::spawn(None, None).state(app);
    let log = fake_audit(&mut state, true);
    let relay = Relay::before(&mut state, "UPDATE \"api_keys\"", Lost::Answer).await;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/accounts/apikeys/{key}/revoke");
    let answer = post(app, &server, &t.users[1], &path, &[]).await;
    relay.assert_lost("the revocation");
    assert_eq!(answer.status_code().as_u16(), 500);
    let told = lines_once(&log, AuditEventType::ApiKeyRevoked, 2).await;
    assert_eq!(told[1]["applied"], false, "{told:?}");
    test_db::cleanup(&mut conn).await;
}

/// Attack: the server changed a tool, and an administrator runs Discover.
/// The tool waits for an approval: the open visits lose it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_tool_a_discovery_sends_back_leaves_the_open_visits() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let t = three_visits(app, "cc_discover").await;
    let listed = json!({"result": {"tools": [
        {"name": "fresh", "description": "a tool", "inputSchema": {"type": "object"}}
    ]}});
    let mut state = MockProxy::spawn_listing(&listed.to_string()).state(app);
    state.supervisor = Some(crate::web::mcp_gaps_e2e_test::supervisor_that_connects());
    state.access_client = crate::web::mcp_gaps_e2e_test::access_with_diagnostic_token(
        app.config.database.url.expose_secret(),
    );
    let _log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/assets/manage/{}/discover-mcp-tools", t.asset.uuid);
    let said = flash_of(&post(app, &server, &t.admin, &path, &[]).await);
    assert!(said.contains("Discovery found"), "{said}");
    for (_, visit) in &t.visits {
        let (status, why, author) = cut_by(&mut conn, *visit).await;
        assert_eq!(status, "terminated", "it still has the tool: {why:?}");
        assert_eq!(author, Some(t.admin.user.id));
    }
    test_db::cleanup(&mut conn).await;
}

/// Limit: a server lists one tool more than Vauban keeps. Nothing is saved,
/// and the administrator reads why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn limit_a_list_of_501_tools_is_refused_with_its_reason() {
    use shared::mcp_policy::DISCOVER_LIST_TOO_LARGE;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for (tools, kept) in [(500, true), (501, false)] {
        let t = three_visits(app, "cc_many").await;
        let tools: Vec<Value> = (0..tools)
            .map(|i| json!({"name": format!("t{i}"), "inputSchema": {"type": "object"}}))
            .collect();
        let listed = json!({"result": {"tools": tools}});
        let mut state = MockProxy::spawn_listing(&listed.to_string()).state(app);
        state.supervisor = Some(crate::web::mcp_gaps_e2e_test::supervisor_that_connects());
        state.access_client = crate::web::mcp_gaps_e2e_test::access_with_diagnostic_token(
            app.config.database.url.expose_secret(),
        );
        let _log = fake_audit(&mut state, true);
        let server = TestServer::new(build_test_router(state)).unwrap();
        let path = format!("/assets/manage/{}/discover-mcp-tools", t.asset.uuid);
        let said = flash_of(&post(app, &server, &t.admin, &path, &[]).await);
        assert_eq!(said.contains("Discovery found"), kept, "{said}");
        assert_eq!(said.contains(DISCOVER_LIST_TOO_LARGE), !kept, "{said}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Limit: the account a drift deletes has the longest name there is. It is
/// deleted all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn limit_a_drift_deletes_an_account_with_the_longest_name() {
    use crate::web::mcp_drift_iam_e2e_test::{drift_through, seed_rule};
    use vauban_web::schema::users;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "soft_delete_user").await;
    let long = format!("{:x<150}", unique_name("cc_long"));
    diesel::update(users::table.filter(users::id.eq(fx.subject.user.id)))
        .set((
            users::username.eq(&long),
            users::email.eq(format!("{}@example.test", "x".repeat(240))),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let _log = fake_audit(&mut state, true);
    let (_, done) = drift_through(&state, &mut conn, &fx, json!({}), None).await;
    done.unwrap();
    let (deleted, name): (bool, String) = users::table
        .filter(users::id.eq(fx.subject.user.id))
        .select((users::is_deleted, users::username))
        .first(&mut conn)
        .await
        .unwrap();
    assert!(deleted, "the account is spared");
    assert_eq!(name.chars().count(), 150);
    assert!(name.contains("_deleted_"), "{name}");
    test_db::cleanup(&mut conn).await;
}

/// The same order for the two other changes a doubt can end visits after.
#[test]
fn a_doubt_is_noted_apart_from_the_cuts_it_leads_to() {
    let deletion = include_str!("../../src/handlers/web/manage_assets.rs");
    let (_, doubt) = deletion
        .split_once("// Dropped, it says nobody knows.\n")
        .unwrap();
    let (doubt, _) = doubt.split_once("ASSET_CHANGE_UNKNOWN").unwrap();
    let noted = doubt.find("drop(announced);").unwrap();
    assert!(noted < doubt.find("notify_policy_changed(").unwrap());
    let catalogue = include_str!("../../src/handlers/web/mcp_discover.rs");
    let (_, noted) = catalogue.split_once("async fn nobody_knows(").unwrap();
    let (noted, _) = noted.split_once("\n}\n").unwrap();
    assert!(noted.contains("audit::correct_apart(state, event);"));
}
