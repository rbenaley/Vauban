//! E2E -- PostgreSQL writes, and its answer never comes. The audit log never
//! says "not applied" of an action that was made, and what follows the
//! action is done. When the database does not come back, the log says that
//! nobody knows.
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum_test::{TestResponse, TestServer};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use serial_test::serial;
use shared::messages::AuditEventType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vauban_web::AppState;
use vauban_web::handlers::web::OUTCOME_UNKNOWN_MESSAGE;
use vauban_web::models::access_contestation::{STATUS_OPEN, STATUS_OVERTURNED};
use vauban_web::models::asset::Asset;
use vauban_web::schema::{
    access_contestations, api_keys, asset_asset_groups, assets, proxy_sessions, user_groups, users,
};
use vauban_web::services::access_contestation as svc;
use vauban_web::services::mcp_discover::catalog_from_config;
use vauban_web::services::mcp_tool_drift::{DriftReport, handle_drift};

use crate::common::{
    AuditLog, RowHold, TestApp, build_test_router, config_of, fake_audit, flash_of, test_db,
};
use crate::fixtures::{
    create_admin_user, create_real_api_key, create_test_session_with_uuid, unique_name,
};
use crate::web::mcp_contestation_claims_e2e_test::contested;
use crate::web::mcp_contestation_user_zone_e2e_test::seed_terminated_mcp;
use crate::web::mcp_drift_iam_e2e_test::{drift_through, lines_of, member_of, seed_rule};
use crate::web::mcp_gaps_e2e_test::{
    MockProxy, PIN, access_with_diagnostic_token, connect, fake_vault, supervisor_that_connects,
};
use crate::web::mcp_rule_audit_e2e_test::post;
use crate::web::mcp_rule_prune_e2e_test::{catalogue, cookie, fixture, mcp_asset, pg, rule};

/// What becomes of the statement a [`Relay`] waits for.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Lost {
    /// Written; the answer never comes, and the database is back at once.
    Answer,
    /// Written; the answer never comes, and neither does the database.
    AnswerThenAll,
    /// Cut before PostgreSQL has it.
    Statement,
    /// Cut while PostgreSQL works on it: it is written later.
    Late,
}

/// A relay in front of the test database. It breaks the connection around
/// the first statement whose text holds `needle`.
pub(crate) struct Relay {
    needle: &'static str,
    lost: Lost,
    armed: AtomicBool,
    down: AtomicBool,
    database: String,
}

impl Relay {
    /// `state` on a pool that goes through the relay.
    pub(crate) async fn before(
        state: &mut AppState,
        needle: &'static str,
        lost: Lost,
    ) -> Arc<Self> {
        let url = state.config.database.url.expose_secret().to_string();
        let (who, place) = url.rsplit_once('@').unwrap();
        let (host, name) = place.split_once('/').unwrap();
        let database = if host.contains(':') {
            host.to_string()
        } else {
            format!("{host}:5432")
        };
        let relay = Arc::new(Self {
            needle,
            lost,
            armed: AtomicBool::new(true),
            down: AtomicBool::new(false),
            database,
        });
        let door = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("{who}@{}/{name}", door.local_addr().unwrap());
        let own = Arc::clone(&relay);
        tokio::spawn(async move {
            while let Ok((client, _)) = door.accept().await {
                if !own.is(&own.down) {
                    tokio::spawn(Arc::clone(&own).carry(client));
                }
            }
        });
        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
        state.db_pool = Pool::builder(manager).max_size(4).build().unwrap();
        relay
    }

    fn is(&self, flag: &AtomicBool) -> bool {
        AtomicBool::load(flag, Ordering::SeqCst)
    }

    pub(crate) fn was_lost(&self) -> bool {
        !self.is(&self.armed)
    }

    /// The statement came, and was lost as asked.
    pub(crate) fn assert_lost(&self, what: &str) {
        assert!(
            !self.is(&self.armed),
            "{what}: no statement held {}",
            self.needle
        );
    }

    async fn carry(self: Arc<Self>, client: TcpStream) {
        let server = TcpStream::connect(&self.database).await.unwrap();
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        let swallow = Arc::new(AtomicBool::new(false));
        let quiet = Arc::clone(&swallow);
        let answers = tokio::spawn(async move {
            while let Some(frame) = frame(&mut from_server, true).await {
                if AtomicBool::load(&quiet, Ordering::SeqCst) {
                    // `Z`: the statement is over, and committed.
                    if frame[0] == b'Z' {
                        return;
                    }
                } else if to_client.write_all(&frame).await.is_err() {
                    return;
                }
            }
        });
        let mut texts: HashMap<Vec<u8>, bool> = HashMap::new();
        let mut typed = false;
        while let Some(frame) = frame(&mut from_client, typed).await {
            // A database that is away answers no old connection either.
            if self.is(&self.down) {
                break;
            }
            let named = |at: usize| -> Vec<u8> {
                frame[at..]
                    .iter()
                    .copied()
                    .take_while(|b| *b != 0)
                    .collect()
            };
            let holds = |bytes: &[u8]| String::from_utf8_lossy(bytes).contains(self.needle);
            let target = match frame[0] {
                b'P' if typed => {
                    texts.insert(named(5), holds(&frame));
                    false
                }
                // The portal's name, then the statement's.
                b'B' if typed => {
                    let statement = named(5 + named(5).len() + 1);
                    texts.get(&statement).copied().unwrap_or(false)
                }
                b'Q' if typed => holds(&frame),
                _ => false,
            };
            typed = true;
            if target && self.armed.swap(false, Ordering::SeqCst) {
                self.down
                    .store(self.lost == Lost::AnswerThenAll, Ordering::SeqCst);
                if self.lost == Lost::Statement {
                    break;
                }
                swallow.store(true, Ordering::SeqCst);
                if frame[0] == b'B' {
                    // Execute and Sync follow it.
                    let mut rest = frame.clone();
                    while let Some(next) = self::frame(&mut from_client, true).await {
                        rest.extend(&next);
                        if next[0] == b'S' {
                            break;
                        }
                    }
                    to_server.write_all(&rest).await.unwrap();
                } else {
                    to_server.write_all(&frame).await.unwrap();
                }
                if self.lost == Lost::Late {
                    // PostgreSQL has it, and nobody listens any more.
                    answers.abort();
                    return;
                }
                answers.await.unwrap();
                return;
            }
            if to_server.write_all(&frame).await.is_err() {
                break;
            }
        }
        answers.abort();
    }
}

/// One message of the PostgreSQL protocol, whole. The first one of a client
/// has no type.
async fn frame(from: &mut (impl AsyncReadExt + Unpin), typed: bool) -> Option<Vec<u8>> {
    let head = if typed { 5 } else { 4 };
    let mut out = vec![0; head];
    from.read_exact(&mut out).await.ok()?;
    let size = u32::from_be_bytes(out[head - 4..].try_into().unwrap()) as usize;
    out.resize(head - 4 + size, 0);
    from.read_exact(&mut out[head..]).await.ok()?;
    Some(out)
}

fn all_lines(log: &AuditLog) -> Vec<Value> {
    let log = log.lock().unwrap();
    let lines = log.iter().map(|(_, d)| serde_json::from_str(d).unwrap());
    lines.collect()
}

fn is_denied(line: &Value) -> bool {
    let named = |k: &str| {
        line[k]
            .as_str()
            .is_some_and(|n| n.ends_with("_not_applied"))
    };
    ["event", "action", "change"].into_iter().any(named)
}

/// The lines that take another one back, or say that nobody knows.
fn second_thoughts(log: &AuditLog) -> Vec<Value> {
    let mut said = all_lines(log);
    said.retain(|d| {
        // The decision of a cut says why it was made: no second thought.
        let why = d.get("decision_id").is_none()
            && d.get("reason").is_some_and(|r| r != "binding")
            && d.get("applied") != Some(&json!(true));
        why || is_denied(d)
            || d.get("applied").is_some_and(|a| *a != true)
            || d.get("not_applied").is_some()
    });
    said
}

/// [`second_thoughts`], once there are `wanted`, or after three seconds: a
/// doubt is noted apart from the change it is about.
async fn thoughts_once(log: &AuditLog, wanted: usize) -> Vec<Value> {
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while second_thoughts(log).len() < wanted && std::time::Instant::now() < limit {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    second_thoughts(log)
}

/// Nothing is taken back, or one line says that nobody knows.
async fn assert_told(log: &AuditLog, lost: Lost, what: &str) {
    let said = thoughts_once(log, usize::from(lost != Lost::Answer)).await;
    if lost == Lost::Answer {
        assert!(said.is_empty(), "{what}: {said:?}");
        return;
    }
    assert_eq!(said.len(), 1, "{what}: {said:?}");
    assert_unknown(&said[0], what);
}

/// The line says that nobody knows, and denies nothing.
fn assert_unknown(line: &Value, what: &str) {
    let unknown = line["reason"] == "outcome_unknown" || line["not_applied"] == "outcome_unknown";
    let denied = is_denied(line);
    let null = line.get("applied").is_some_and(Value::is_null);
    assert!(unknown && null && !denied, "{what}: {line}");
}

const LOST: [Lost; 2] = [Lost::Answer, Lost::AnswerThenAll];

/// Attack: the claim of a drift is written and its answer lost. Read as the
/// claim of somebody else, it would spare the user without a word.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_drift_whose_claim_lost_its_answer_is_sanctioned_all_the_same() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // A visit another test left open would be rechecked here.
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let relay = Relay::before(&mut state, "$7::jsonb", Lost::Answer).await;
    let (visit, done) = drift_through(&state, &mut conn, &fx, json!({}), None).await;
    done.unwrap();
    relay.assert_lost("claim");
    assert!(!member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    assert_eq!(lines_of(&log, AuditEventType::GroupMemberRemoved).len(), 1);
    let reason: Option<String> = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select(proxy_sessions::termination_reason)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(reason.as_deref(), Some("mandate_drift"));
    // The same notice again finds it claimed by another.
    vauban_web::services::mcp_drift::apply_mandate_drift(
        &state,
        &visit.to_string(),
        "purge_tasks",
        "binding",
        "M-audit",
        &fx.subject.user.uuid.to_string(),
    )
    .await
    .unwrap();
    assert_eq!(lines_of(&log, AuditEventType::GroupMemberRemoved).len(), 1);
    test_db::cleanup(&mut conn).await;
}

async fn catalogue_action(
    app: &TestApp,
    state: &AppState,
    who: &crate::fixtures::TestUser,
    asset: &Asset,
    route: &str,
) -> TestResponse {
    let csrf = app.generate_csrf_token();
    let shown = vauban_web::services::mcp_discover::approve_all_digest(&asset.connection_config);
    let mut form = vec![("csrf_token", csrf.as_str())];
    match route {
        "approve-mcp-tools" => form.push(("shown", shown.as_str())),
        "disapprove-mcp-tool" => form.push(("tool_name", "read")),
        _ => {}
    }
    TestServer::new(build_test_router(state.clone()))
        .unwrap()
        .post(&format!("/assets/manage/{}/{route}", asset.uuid))
        .add_header(COOKIE, cookie(who, &csrf))
        .form(&form)
        .await
}

/// Attack: a tool is approved, or taken away, and the answer is lost. The
/// log must not say it was not, and the visits that had the tool end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_catalogue_change_whose_answer_is_lost_is_never_called_stale() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // A visit another test left open would be rechecked here.
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_cat").await;
    rule(app, &f, (pg(&["read"]), None, None)).await;
    for lost in LOST {
        for (route, saved) in [
            ("approve-mcp-tools", "catalogue updated"),
            ("disapprove-mcp-tool", "disapproved"),
            ("discover-mcp-tools", "Discovery found"),
        ] {
            let approved = route != "approve-mcp-tools";
            let mut config = catalogue(&["read"], approved);
            config["mcp_upstream_tls_spki"] = json!(PIN);
            let asset = mcp_asset(app, f.ag_id, config).await;
            let listed = json!({"result": {"tools": [
                {"name": "fresh", "description": "a tool", "inputSchema": {"type": "object"}}
            ]}});
            let mut state = MockProxy::spawn_listing(&listed.to_string()).state(app);
            state.supervisor = Some(supervisor_that_connects());
            state.access_client =
                access_with_diagnostic_token(app.config.database.url.expose_secret());
            let log = fake_audit(&mut state, true);
            let relay = Relay::before(&mut state, "UPDATE \"assets\"", lost).await;
            let said = flash_of(&catalogue_action(app, &state, &f.admin, &asset, route).await);
            relay.assert_lost(&format!("{route} {lost:?}: {said}"));
            let expected = if lost == Lost::Answer {
                saved
            } else {
                OUTCOME_UNKNOWN_MESSAGE
            };
            assert!(said.contains(expected), "{route} {lost:?}: {said}");
            assert_told(&log, lost, route).await;
            assert_ne!(
                config_of(app, &asset).await,
                asset.connection_config,
                "{route}: written"
            );
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Battle: the answer to an approval, or to a disapproval, is lost, and
/// another administrator changes the catalogue before it is read again:
/// nobody can tell. A tool that may be gone ends the visits that had it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_lost_approval_overtaken_by_another_change_is_in_doubt() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // A visit another test left open would be rechecked here.
    test_db::cleanup(&mut conn).await;
    for (route, approved) in [("approve-mcp-tools", false), ("disapprove-mcp-tool", true)] {
        let f = fixture(app, "la_over").await;
        diesel::insert_into(user_groups::table)
            .values((
                user_groups::user_id.eq(f.admin.user.id),
                user_groups::group_id.eq(f.ug_id),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        rule(app, &f, (pg(&["read"]), None, None)).await;
        let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], approved)).await;
        let (_, visit) =
            create_test_session_with_uuid(&mut conn, f.admin.user.id, asset.id, "mcp", "active")
                .await;
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        let relay = Relay::before(&mut state, "UPDATE \"assets\"", Lost::AnswerThenAll).await;
        let other = async {
            // Written once the relay has swallowed the answer.
            while config_of(app, &asset).await == asset.connection_config {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            diesel::update(assets::table.filter(assets::id.eq(asset.id)))
                .set(assets::connection_config.eq(catalogue(&["other"], true)))
                .execute(&mut app.get_conn().await)
                .await
                .unwrap();
            relay.down.store(false, Ordering::SeqCst);
        };
        let (resp, ()) = tokio::join!(
            catalogue_action(app, &state, &f.admin, &asset, route),
            other
        );
        let said = flash_of(&resp);
        assert!(said.contains(OUTCOME_UNKNOWN_MESSAGE), "{route}: {said}");
        let mut changes = all_lines(&log);
        changes.retain(|d| d.get("action").is_some() && d["reason"] == "outcome_unknown");
        assert_eq!(changes.len(), 1, "{route}: {changes:?}");
        let (status, why): (String, Option<String>) = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(visit))
            .select((proxy_sessions::status, proxy_sessions::termination_reason))
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            status == "terminated",
            approved,
            "{route}: {status} {why:?}"
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: an MCP server moves, joins a group, leaves one or is made in one,
/// and the answer is lost. The log keeps the change that was made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_server_change_whose_answer_is_lost_stays_in_the_log() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // A visit another test left open would be rechecked here.
    test_db::cleanup(&mut conn).await;
    let (f, away) = (fixture(app, "la_srv").await, fixture(app, "la_away").await);
    for lost in LOST {
        for (what, needle) in [
            ("move by page", "UPDATE \"assets\""),
            ("move by api", "COMMIT"),
            ("key by page", "UPDATE \"assets\""),
            ("join", "COMMIT"),
            ("leave", "DELETE FROM \"asset_asset_groups\""),
            ("made by api", "COMMIT"),
            ("made by page", "INSERT INTO \"assets\""),
            ("made quiet by page", "INSERT INTO \"assets\""),
            ("described by page", "UPDATE \"assets\""),
            ("described by api", "COMMIT"),
        ] {
            let mut config = catalogue(&["read"], true);
            if what == "key by page" {
                // Identity forwarded without a signing key: this edit makes it.
                config["forward_identity_headers"] = json!(true);
            }
            let asset = mcp_asset(app, f.ag_id, config).await;
            let mut state = app.app_state.clone();
            state.config.assets.allow_multiple_groups_per_asset = true;
            state.vault_client = Some(fake_vault());
            let log = fake_audit(&mut state, true);
            let relay = Relay::before(&mut state, needle, lost).await;
            let server = TestServer::new(build_test_router(state)).unwrap();
            let id = asset.uuid.to_string();
            let stays = what == "key by page" || what.starts_with("described");
            let port = (asset.port + i32::from(!stays)).to_string();
            let fresh = unique_name("la-new");
            let host = format!("{fresh}.example.test");
            let edit = [
                ("name", asset.name.as_str()),
                ("hostname", asset.hostname.as_str()),
                ("port", port.as_str()),
                ("status", "online"),
                ("mcp_forward_identity", "on"),
            ];
            let new = [
                ("name", fresh.as_str()),
                ("hostname", host.as_str()),
                ("port", "19003"),
                ("asset_type", "mcp"),
                ("status", "online"),
                ("mcp_forward_identity", "on"),
            ];
            let one = [("asset_uuids", id.as_str()), ("asset_uuid", id.as_str())];
            let page = async |path: String, form: &[(&str, &str)]| {
                flash_of(&post(app, &server, &f.admin, &path, form).await)
            };
            let said = match what {
                "move by page" | "key by page" => {
                    page(format!("/assets/manage/{id}/edit"), &edit).await
                }
                "join" => {
                    let group = away.ag_uuid;
                    page(format!("/assets/manage/groups/{group}/add-asset"), &one).await
                }
                "leave" => {
                    let group = f.ag_uuid;
                    page(format!("/assets/manage/groups/{group}/remove-asset"), &one).await
                }
                "made by page" => page("/assets/manage/new".into(), &new).await,
                // Nobody's identity goes there: no other line tells of it.
                "made quiet by page" => {
                    page("/assets/manage/new".into(), &new[..new.len() - 1]).await
                }
                "described by page" => {
                    let mut said = edit.to_vec();
                    said.pop();
                    said.push(("description", fresh.as_str()));
                    page(format!("/assets/manage/{id}/edit"), &said).await
                }
                _ => {
                    let request = if what != "made by api" {
                        let change = if what == "move by api" {
                            json!({ "port": asset.port + 1 })
                        } else {
                            json!({ "description": fresh })
                        };
                        server
                            .put(&format!("/api/v1/assets/manage/{id}"))
                            .json(&change)
                    } else {
                        server
                            .post("/api/v1/assets/manage")
                            .json(&json!({"name": fresh, "hostname": host, "port": 19003,
                                    "asset_type": "mcp", "group_ids": [f.ag_id]}))
                    };
                    let answer = request
                        .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
                        .await;
                    answer.status_code().to_string()
                }
            };
            relay.assert_lost(&format!("{what} {lost:?}: {said}"));
            let done = match what {
                "move by page" | "key by page" | "described by page" => "updated successfully",
                "move by api" | "described by api" => "200",
                "leave" => "removed from group",
                "made by page" | "made quiet by page" => "created successfully",
                "made by api" => "200",
                _ => "",
            };
            if lost == Lost::Answer {
                assert!(said.contains(done), "{what}: {said}");
            }
            if lost == Lost::AnswerThenAll && !what.ends_with("by api") {
                let doubt = vauban_web::services::mcp_lost_answer::ASSET_CHANGE_UNKNOWN;
                assert!(said.contains(doubt), "{what}: {said}");
            }
            if what.ends_with("by api") && lost == Lost::AnswerThenAll {
                assert!(said.contains("503"), "{what}: {said}");
            }
            if what.starts_with("made") {
                thoughts_once(&log, usize::from(lost == Lost::AnswerThenAll)).await;
                let made = log.lock().unwrap();
                let made = made.iter().filter(|(t, d)| {
                    *t == AuditEventType::AssetCreated && d.contains(fresh.as_str())
                });
                // Announced, then in doubt.
                let lines = 1 + usize::from(lost == Lost::AnswerThenAll);
                assert_eq!(made.count(), lines, "{what} {lost:?}");
            }
            let two =
                ["move by page", "key by page", "made by page", "made by api"].contains(&what);
            if two && lost == Lost::AnswerThenAll {
                // The change, and the identity or the group that goes with it.
                let said = thoughts_once(&log, 2).await;
                assert_eq!(said.len(), 2, "{said:?}");
                for line in &said {
                    assert_unknown(line, what);
                }
            } else {
                assert_told(&log, lost, what).await;
            }
            // Written each time, as the log says.
            let there: i64 = match what {
                "made by api" | "made by page" | "made quiet by page" => {
                    let made = assets::table.filter(assets::name.eq(&fresh)).count();
                    made.get_result(&mut conn).await.unwrap()
                }
                "described by api" | "described by page" => {
                    let told = assets::table.filter(assets::description.eq(&fresh)).count();
                    told.get_result(&mut conn).await.unwrap()
                }
                "key by page" => {
                    let config = config_of(app, &asset).await;
                    i64::from(config["identity_signing_key"].is_string())
                }
                "join" | "leave" => {
                    let held = asset_asset_groups::table
                        .filter(asset_asset_groups::asset_id.eq(asset.id))
                        .count();
                    let held: i64 = held.get_result(&mut conn).await.unwrap();
                    if what == "join" { held - 1 } else { 1 - held }
                }
                _ => {
                    let moved = assets::table
                        .filter(assets::id.eq(asset.id))
                        .filter(assets::port.eq(asset.port + 1))
                        .count();
                    moved.get_result(&mut conn).await.unwrap()
                }
            };
            assert_eq!(there, 1, "{what}");
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the signing key of a server never reaches PostgreSQL. The page
/// says it failed, the log takes its line back, and no key is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_identity_key_that_was_not_written_is_said_not_made() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_nokey").await;
    let mut config = catalogue(&["read"], true);
    config["forward_identity_headers"] = json!(true);
    let asset = mcp_asset(app, f.ag_id, config.clone()).await;
    let mut state = app.app_state.clone();
    state.vault_client = Some(fake_vault());
    let log = fake_audit(&mut state, true);
    let relay = Relay::before(&mut state, "UPDATE \"assets\"", Lost::Statement).await;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let port = asset.port.to_string();
    let form = [
        ("name", asset.name.as_str()),
        ("hostname", asset.hostname.as_str()),
        ("port", port.as_str()),
        ("status", "online"),
        ("mcp_forward_identity", "on"),
    ];
    let path = format!("/assets/manage/{}/edit", asset.uuid);
    let said = flash_of(&post(app, &server, &f.admin, &path, &form).await);
    relay.assert_lost("key");
    assert!(said.contains("Failed to update asset"), "{said}");
    let back = second_thoughts(&log);
    // The edit, then the key it was to bring.
    assert_eq!(back.len(), 2, "{back:?}");
    assert_eq!(back[0]["reason"], "not_written", "{back:?}");
    assert_eq!(back[1]["reason"], "database_error", "{back:?}");
    assert_eq!(config_of(app, &asset).await, config);
    test_db::cleanup(&mut conn).await;
}

/// Attack: a server moves, the answer is lost and somebody writes the asset
/// again before it is read. Nobody can tell, so nobody is told "failed", and
/// a visit opened for the server of before ends at once, by who moved it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_server_move_nobody_can_tell_is_not_said_failed() {
    use vauban_web::services::mcp_lost_answer::ASSET_CHANGE_UNKNOWN;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_told").await;
    rule(app, &f, (pg(&["read"]), None, None)).await;
    let owner =
        crate::fixtures::create_test_user(&mut conn, &app.auth_service, &unique_name("lt")).await;
    diesel::insert_into(user_groups::table)
        .values((
            user_groups::user_id.eq(owner.user.id),
            user_groups::group_id.eq(f.ug_id),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    for by in ["page", "api"] {
        let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
        let (_, visit) =
            create_test_session_with_uuid(&mut conn, owner.user.id, asset.id, "mcp", "active")
                .await;
        let opened = vauban_web::services::mcp_session::visit_metadata(
            &asset,
            None,
            None,
            Default::default(),
            None,
        );
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set(proxy_sessions::metadata.eq(opened))
            .execute(&mut conn)
            .await
            .unwrap();
        let mut state = app.app_state.clone();
        fake_audit(&mut state, true);
        // The API writes in a transaction: only its end can be in doubt.
        let needle = if by == "api" {
            "COMMIT"
        } else {
            "UPDATE \"assets\""
        };
        let relay = Relay::before(&mut state, needle, Lost::AnswerThenAll).await;
        // One connection for everything: none is kept while others are asked.
        state.db_pool.resize(1);
        let port = async || -> i32 {
            assets::table
                .filter(assets::id.eq(asset.id))
                .select(assets::port)
                .first(&mut app.get_conn().await)
                .await
                .unwrap()
        };
        let other = async {
            while port().await == asset.port {
                a_moment().await;
            }
            diesel::update(assets::table.filter(assets::id.eq(asset.id)))
                .set(assets::port.eq(asset.port + 2))
                .execute(&mut app.get_conn().await)
                .await
                .unwrap();
            relay.down.store(false, Ordering::SeqCst);
        };
        let act = async {
            if by == "page" {
                return move_by_page(app, &state, &f.admin, &asset).await;
            }
            let server = TestServer::new(build_test_router(state.clone())).unwrap();
            let answer = server
                .put(&format!("/api/v1/assets/manage/{}", asset.uuid))
                .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
                .json(&json!({ "port": asset.port + 1 }))
                .await;
            assert_eq!(answer.status_code().as_u16(), 503);
            answer.text()
        };
        let both = async { tokio::join!(act, other).0 };
        let said = tokio::time::timeout(std::time::Duration::from_secs(60), both)
            .await
            .unwrap_or_else(|_| panic!("{by}: a connection is kept"));
        relay.assert_lost(by);
        assert!(said.contains(ASSET_CHANGE_UNKNOWN), "{by}: {said}");
        let cut: (String, Option<String>, Option<i32>) = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(visit))
            .select((
                proxy_sessions::status,
                proxy_sessions::termination_reason,
                proxy_sessions::decision_by_id,
            ))
            .first(&mut conn)
            .await
            .unwrap();
        let expected = (
            "terminated".to_string(),
            Some("asset_reconfigured".to_string()),
            Some(f.admin.user.id),
        );
        assert_eq!(cut, expected, "{by}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a step of a contestation is written and its answer lost: the
/// person gets it, and the log keeps it. A step PostgreSQL never had is
/// corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_contestation_step_whose_answer_is_lost_is_kept() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // A visit another test left open would be rechecked here.
    test_db::cleanup(&mut conn).await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("la_a")).await;
    let first = create_admin_user(&mut conn, &app.auth_service, &unique_name("la_b")).await;
    let second = create_admin_user(&mut conn, &app.auth_service, &unique_name("la_c")).await;
    for lost in [Lost::Answer, Lost::AnswerThenAll, Lost::Statement] {
        for step in ["open", "claim", "take over", "resolve", "expire"] {
            let mut state = app.app_state.clone();
            let log = fake_audit(&mut state, true);
            let needle = if step == "open" {
                "INSERT INTO \"access_contestations\""
            } else {
                "UPDATE \"access_contestations\""
            };
            let (row, subject) = contested(app, &mut conn, author.user.id).await;
            if step == "take over" || step == "expire" {
                svc::claim_contestation(&app.app_state, row.uuid, first.user.id)
                    .await
                    .unwrap();
            }
            let now = chrono::Utc::now();
            if step == "expire" {
                diesel::update(access_contestations::table)
                    .filter(access_contestations::id.eq(row.id))
                    .set(access_contestations::claimed_at.eq(now - chrono::Duration::hours(30)))
                    .execute(&mut conn)
                    .await
                    .unwrap();
            }
            let relay = Relay::before(&mut state, needle, lost).await;
            let done = match step {
                "open" => {
                    let (visit, _) = seed_terminated_mcp(&mut conn, subject, author.user.id).await;
                    let visit = svc::load_session_by_uuid(&app.app_state, visit)
                        .await
                        .unwrap();
                    svc::open_contestation(&state, &visit, subject, "I needed it for the close")
                        .await
                        .map(|_| ())
                }
                "claim" => svc::claim_contestation(&state, row.uuid, first.user.id)
                    .await
                    .map(|r| assert_eq!(r.claimed_by_id, Some(first.user.id))),
                "take over" => svc::take_over_contestation(&state, row.uuid, second.user.id)
                    .await
                    .map(|r| assert_eq!(r.claimed_by_id, Some(second.user.id))),
                "resolve" => svc::overturn_contestation(&state, row.uuid, first.user.id, "wrong")
                    .await
                    .map(|r| assert_eq!(r.row.status, STATUS_OVERTURNED)),
                _ => svc::release_expired_claims(&state, now).await.map(|r| {
                    assert_eq!(r.len(), usize::from(lost == Lost::Answer));
                    assert!(r.iter().all(|r| r.status == STATUS_OPEN));
                }),
            };
            relay.assert_lost(step);
            assert_eq!(
                done.is_ok(),
                lost == Lost::Answer || step == "expire",
                "{step} {lost:?}: {done:?}"
            );
            if lost == Lost::Statement {
                let said = all_lines(&log);
                assert_eq!(said.len(), 2, "{step}: {said:?}");
                let undone = said[1]["applied"] == false
                    || said[1]["change"]
                        .as_str()
                        .is_some_and(|c| c.ends_with("_not_applied"));
                assert!(undone, "{step}: {said:?}");
            } else {
                assert_told(&log, lost, step).await;
            }
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// The decision of a cut, the quarantine of a changed tool and the signing
/// key of an asset are written, and the answer is lost: each stays in the
/// log as made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_write_of_vauban_itself_whose_answer_is_lost_stays_in_the_log() {
    use vauban_web::services::mcp_identity_key::seal_missing_identity_key;
    use vauban_web::services::mcp_recheck::decide_undecided_cuts;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // A visit another test left open would be rechecked here.
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_own").await;
    for lost in LOST {
        for what in ["decision", "quarantine", "key"] {
            let mut config = catalogue(&["read"], true);
            config["forward_identity_headers"] = json!(what == "key");
            let asset = mcp_asset(app, f.ag_id, config.clone()).await;
            let status = if what == "decision" {
                "terminated"
            } else {
                "active"
            };
            let (_, visit) =
                create_test_session_with_uuid(&mut conn, f.admin.user.id, asset.id, "mcp", status)
                    .await;
            let row = proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit));
            if what == "decision" {
                diesel::update(row)
                    .set((
                        proxy_sessions::decision_actor.eq("system:mcp_proxy_restart"),
                        proxy_sessions::termination_reason.eq("mcp_proxy_restart"),
                        proxy_sessions::disconnected_at.eq(chrono::Utc::now()),
                    ))
                    .execute(&mut conn)
                    .await
                    .unwrap();
            }
            let mut state = app.app_state.clone();
            state.vault_client = Some(fake_vault());
            let log = fake_audit(&mut state, true);
            let needle = if what == "decision" {
                "UPDATE \"proxy_sessions\""
            } else {
                "UPDATE \"assets\""
            };
            let relay = Relay::before(&mut state, needle, lost).await;
            let known = lost == Lost::Answer;
            match what {
                "decision" => {
                    let decided = decide_undecided_cuts(&state).await;
                    assert_eq!(decided, usize::from(known), "{lost:?}");
                }
                "quarantine" => {
                    let report = changed_tool(visit, &asset);
                    let done = handle_drift(&state, report).await;
                    assert_eq!(done.is_ok(), known, "{lost:?}: {done:?}");
                }
                _ => {
                    let sealed =
                        seal_missing_identity_key(&state, asset.id, &asset.uuid, &config).await;
                    assert_eq!(sealed.is_ok(), known);
                    if let Ok(sealed) = sealed {
                        assert_eq!(sealed, config_of(app, &asset).await);
                    }
                }
            }
            relay.assert_lost(what);
            assert_told(&log, lost, what).await;
            let decision: Option<String> = row
                .select(proxy_sessions::decision_id)
                .first(&mut conn)
                .await
                .unwrap();
            assert!(decision.is_some() || what != "decision");
            assert_eq!(
                config_of(app, &asset).await == config,
                what == "decision",
                "{what}"
            );
            diesel::delete(row).execute(&mut conn).await.unwrap();
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// The proxy's report that the server changed its tool `read`.
fn changed_tool(visit: uuid::Uuid, asset: &Asset) -> DriftReport {
    let live = json!({"name": "read", "description": "another one",
                      "inputSchema": {"type": "object"}});
    let approved = &catalog_from_config(&asset.connection_config)[0];
    DriftReport {
        session_id: visit.to_string(),
        asset_id: asset.uuid.to_string(),
        tool: "read".into(),
        approved_fp: approved.approved_card_fingerprint(),
        live_fp: shared::mcp_tool_fingerprint::ToolDefinition::from_tool(&live)
            .unwrap()
            .fingerprint(),
        live_definition_json: live.to_string(),
    }
}

/// `asset` through the edit page, its server on another port.
async fn move_by_page(
    app: &TestApp,
    state: &AppState,
    who: &crate::fixtures::TestUser,
    asset: &Asset,
) -> String {
    let server = TestServer::new(build_test_router(state.clone())).unwrap();
    let port = (asset.port + 1).to_string();
    let form = [
        ("name", asset.name.as_str()),
        ("hostname", asset.hostname.as_str()),
        ("port", port.as_str()),
        ("status", "online"),
    ];
    let path = format!("/assets/manage/{}/edit", asset.uuid);
    flash_of(&post(app, &server, who, &path, &form).await)
}

async fn a_moment() {
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
}

/// Attack: the connection breaks while PostgreSQL still works on the write
/// (here it waits for a lock). It is not there at the first look, and lands
/// after it: the log does not deny it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_write_that_lands_after_the_first_look_is_not_denied() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_late").await;
    for what in ["move", "quarantine"] {
        let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
        let (_, visit) =
            create_test_session_with_uuid(&mut conn, f.admin.user.id, asset.id, "mcp", "active")
                .await;
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        let hold = RowHold::take(app, "assets", asset.id).await;
        let relay = Relay::before(&mut state, "UPDATE \"assets\"", Lost::Late).await;
        let release = async {
            while relay.is(&relay.armed) {
                a_moment().await;
            }
            // Past the first look, before the last.
            tokio::time::sleep(vauban_web::waits::wait(std::time::Duration::from_millis(
                600,
            )))
            .await;
            hold.commit().await;
        };
        let act = async {
            if what == "move" {
                let said = move_by_page(app, &state, &f.admin, &asset).await;
                assert!(said.contains("updated successfully"), "{said}");
            } else {
                let done = handle_drift(&state, changed_tool(visit, &asset)).await;
                assert!(done.is_ok(), "{done:?}");
            }
        };
        tokio::join!(act, release);
        assert_told(&log, Lost::Answer, what).await;
    }
    test_db::cleanup(&mut conn).await;
}

/// Battle: a write is made, its answer lost, and somebody else changes the
/// same row before it is read again. What is still there is known as made;
/// what is not is told as unknown, never denied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_write_overtaken_before_it_is_read_again_is_not_denied() {
    use vauban_web::services::mcp_identity_key::seal_missing_identity_key;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_race").await;
    let first = create_admin_user(&mut conn, &app.auth_service, &unique_name("la_r1")).await;
    let second = create_admin_user(&mut conn, &app.auth_service, &unique_name("la_r2")).await;
    for what in ["quarantine", "quarantine undone", "key", "move", "claim"] {
        let mut config = catalogue(&["read"], true);
        config["forward_identity_headers"] = json!(what == "key");
        let asset = mcp_asset(app, f.ag_id, config.clone()).await;
        let (_, visit) =
            create_test_session_with_uuid(&mut conn, f.admin.user.id, asset.id, "mcp", "active")
                .await;
        let (row, _) = contested(app, &mut conn, f.admin.user.id).await;
        let mut state = app.app_state.clone();
        state.vault_client = Some(fake_vault());
        let log = fake_audit(&mut state, true);
        let needle = if what == "claim" {
            "UPDATE \"access_contestations\""
        } else {
            "UPDATE \"assets\""
        };
        let relay = Relay::before(&mut state, needle, Lost::AnswerThenAll).await;
        let now = async || -> Asset {
            assets::table
                .filter(assets::id.eq(asset.id))
                .first(&mut app.get_conn().await)
                .await
                .unwrap()
        };
        let other = async {
            if what == "claim" {
                while svc::take_over_contestation(&app.app_state, row.uuid, second.user.id)
                    .await
                    .is_err()
                {
                    a_moment().await;
                }
            } else {
                let mut written = now().await;
                while (written.port, &written.connection_config) == (asset.port, &config) {
                    a_moment().await;
                    written = now().await;
                }
                if what == "quarantine undone" {
                    // Approved again, as the server was.
                    written.connection_config = config.clone();
                }
                written.connection_config["seen_by"] = json!("somebody else");
                diesel::update(assets::table.filter(assets::id.eq(asset.id)))
                    .set((
                        assets::connection_config.eq(&written.connection_config),
                        assets::port.eq(written.port + i32::from(what == "move")),
                    ))
                    .execute(&mut app.get_conn().await)
                    .await
                    .unwrap();
            }
            relay.down.store(false, Ordering::SeqCst);
        };
        let act = async {
            match what {
                "quarantine" => {
                    let done = handle_drift(&state, changed_tool(visit, &asset)).await;
                    assert!(done.is_ok(), "{done:?}");
                }
                "quarantine undone" => {
                    // Not acknowledged: the proxy reports it again.
                    let done = handle_drift(&state, changed_tool(visit, &asset)).await;
                    assert!(done.is_err());
                }
                "key" => {
                    let sealed = seal_missing_identity_key(&state, asset.id, &asset.uuid, &config);
                    let sealed = sealed.await.unwrap();
                    assert_eq!(sealed["seen_by"], "somebody else", "the row as it is");
                    assert!(sealed["identity_signing_key"].is_string());
                }
                "move" => {
                    move_by_page(app, &state, &f.admin, &asset).await;
                }
                _ => {
                    let claimed = svc::claim_contestation(&state, row.uuid, first.user.id).await;
                    assert!(claimed.is_err(), "it is another's by now");
                }
            }
        };
        tokio::join!(act, other);
        relay.assert_lost(what);
        let wanted = usize::from(!matches!(what, "quarantine" | "key"));
        let said = thoughts_once(&log, wanted).await;
        if wanted == 0 {
            assert!(said.is_empty(), "{what}: {said:?}");
        } else {
            assert_eq!(said.len(), 1, "{what}: {said:?}");
            assert_unknown(&said[0], what);
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the sanction of a drift is made, its answer lost, and the database
/// stays away longer than the tries of a refusal last. The log never denies
/// it, and what follows it is done: the other visits of the key, or of the
/// account, end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_sanction_is_not_denied_while_the_database_is_away() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for (iam, kind) in [
        ("revoke_opener_key", AuditEventType::ApiKeyRevoked),
        ("soft_delete_user", AuditEventType::UserDeleted),
    ] {
        let fx = seed_rule(&mut conn, app, iam).await;
        let user = fx.subject.user.id;
        let scopes = [vauban_web::models::api_key::ApiKeyScope::Write];
        let (key, _) = create_real_api_key(&mut conn, user, &scopes, None).await;
        let meta = json!({ "api_key_id": key.to_string() });
        let (_, other) =
            create_test_session_with_uuid(&mut conn, user, fx.asset_id, "mcp", "active").await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(other)))
            .set(proxy_sessions::metadata.eq(&meta))
            .execute(&mut conn)
            .await
            .unwrap();
        let mut state = app.app_state.clone();
        let relay = Relay::before(&mut state, "COMMIT", Lost::AnswerThenAll).await;
        // Its own transaction, not one before it.
        relay.armed.store(false, Ordering::SeqCst);
        let arming = Arc::clone(&relay);
        let log = crate::common::fake_audit_deciding(&mut state, move |t, _| {
            if *t == kind {
                arming.armed.store(true, Ordering::SeqCst);
            }
            true
        });
        let back = async {
            while !relay.is(&relay.down) {
                a_moment().await;
            }
            tokio::time::sleep(vauban_web::waits::wait(std::time::Duration::from_secs(5))).await;
            relay.down.store(false, Ordering::SeqCst);
        };
        let ((_, done), ()) = tokio::join!(drift_through(&state, &mut conn, &fx, meta, None), back);
        done.unwrap();
        let said = lines_of(&log, kind);
        assert_eq!(said.len(), 1, "{iam}: {said:?}");
        assert_eq!(said[0]["applied"], true);
        let kept = if kind == AuditEventType::ApiKeyRevoked {
            let active = api_keys::table
                .filter(api_keys::uuid.eq(key))
                .select(api_keys::is_active);
            active.first::<bool>(&mut conn).await.unwrap()
        } else {
            let active = users::table
                .filter(users::id.eq(user))
                .select(users::is_active);
            active.first::<bool>(&mut conn).await.unwrap()
        };
        assert!(!kept, "{iam}");
        let status: String = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(other))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(status, "terminated", "{iam}: the other visit");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: vauban-web runs without its audit client. No MCP right is given
/// or taken, no contestation moves: nothing would keep a trace.
#[tokio::test]
#[serial]
async fn attack_no_mcp_right_changes_without_an_audit_client() {
    struct Needed;
    impl Drop for Needed {
        fn drop(&mut self) {
            vauban_web::services::audit::needs_the_audit(false);
        }
    }
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // A visit another test left open would be rechecked here.
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_none").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], false)).await;
    let (row, _) = contested(app, &mut conn, f.admin.user.id).await;
    let other = create_admin_user(&mut conn, &app.auth_service, &unique_name("la_no")).await;
    let mut state = app.app_state.clone();
    state.audit_client = None;
    let _needed = Needed;
    vauban_web::services::audit::needs_the_audit(true);
    let said = catalogue_action(app, &state, &f.admin, &asset, "approve-mcp-tools").await;
    assert!(flash_of(&said).contains("Nothing was saved"));
    assert_eq!(config_of(app, &asset).await, asset.connection_config);
    svc::claim_contestation(&state, row.uuid, other.user.id)
        .await
        .unwrap_err();
    let status: String = access_contestations::table
        .filter(access_contestations::id.eq(row.id))
        .select(access_contestations::status)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(status, STATUS_OPEN);
    // Nor is a report of the proxy acknowledged: it sends it again.
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, f.admin.user.id, asset.id, "mcp", "active").await;
    for session in [visit.to_string(), uuid::Uuid::new_v4().to_string()] {
        vauban_web::services::mcp_tool_drift::handle_unverifiable(
            &state,
            &session,
            &asset.uuid.to_string(),
            "d",
        )
        .await
        .unwrap_err();
    }
    assert_eq!(config_of(app, &asset).await, asset.connection_config);
    // Read by the program at its start.
    let main = include_str!("../../src/main.rs");
    assert!(main.contains("audit::needs_the_audit(true);"));

    test_db::cleanup(&mut conn).await;
}

/// Attack: the step of a contestation is saved, and its answer lost for good.
/// The person is not told that nothing changed. When the database refuses it,
/// they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_contestation_step_of_unknown_outcome_is_not_denied() {
    use vauban_web::handlers::web::STEP_UNKNOWN;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("la_sa")).await;
    let judge = create_admin_user(&mut conn, &app.auth_service, &unique_name("la_sj")).await;
    let (row, _) = contested(app, &mut conn, author.user.id).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let needle = "UPDATE \"access_contestations\"";
    let relay = Relay::before(&mut state, needle, Lost::AnswerThenAll).await;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/sessions/mcp/contestations/{}/claim", row.uuid);
    let r = post(app, &server, &judge, &path, &[]).await;
    relay.assert_lost("claim");
    let said = flash_of(&r);
    assert!(said.contains(STEP_UNKNOWN), "{said}");
    assert!(!said.contains("Nothing was changed"), "{said}");
    assert_told(&log, Lost::AnswerThenAll, "claim").await;
    test_db::cleanup(&mut conn).await;
}

/// The database fails before the change reaches it: a key is told that the
/// service is unavailable, not that its request is wrong. Nothing is there,
/// and the log takes its line back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_api_change_that_never_reached_the_database_is_unavailable() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_never").await;
    // Not the prelude's traits: `or` here is the one of SQL.
    use diesel::BoolExpressionMethods;
    for (what, needle) in [
        ("move", "UPDATE \"assets\""),
        ("make", "INSERT INTO \"assets\""),
    ] {
        let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
        let mut state = app.app_state.clone();
        state.vault_client = Some(fake_vault());
        let log = fake_audit(&mut state, true);
        let relay = Relay::before(&mut state, needle, Lost::Statement).await;
        let server = TestServer::new(build_test_router(state)).unwrap();
        let fresh = unique_name("la-never");
        let request = if what == "move" {
            server
                .put(&format!("/api/v1/assets/manage/{}", asset.uuid))
                .json(&json!({ "port": asset.port + 1 }))
        } else {
            server.post("/api/v1/assets/manage").json(
                &json!({"name": fresh, "hostname": format!("{fresh}.example.test"),
                    "port": 19003, "asset_type": "mcp", "group_ids": [f.ag_id]}),
            )
        };
        let answer = request
            .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
            .await;
        relay.assert_lost(what);
        assert_eq!(answer.status_code().as_u16(), 503, "{what}");
        let back = second_thoughts(&log);
        // The server, and the group it was to join.
        assert_eq!(back.len(), 1 + usize::from(what == "make"), "{back:?}");
        for line in &back {
            assert!(
                line["applied"] == json!(false) && line["reason"] == "not_written",
                "{what}: {line}"
            );
        }
        let there: i64 = assets::table
            .filter(
                assets::name
                    .eq(&fresh)
                    .or(assets::port.eq(asset.port + 1).and(assets::id.eq(asset.id))),
            )
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(there, 0, "{what}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the audit log confirms nothing. No MCP server is made, and none
/// gets another secret, by the page or by the API.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_no_mcp_server_is_made_or_edited_without_the_audit() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_quiet").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
    let id = asset.uuid.to_string();
    let port = asset.port.to_string();
    let mut state = app.app_state.clone();
    state.vault_client = Some(fake_vault());
    let _log = fake_audit(&mut state, false);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let before = config_of(app, &asset).await;
    let fresh = unique_name("la-quiet");
    let host = format!("{fresh}.example.test");
    let same = [
        ("name", asset.name.as_str()),
        ("hostname", asset.hostname.as_str()),
        ("port", port.as_str()),
        ("status", "online"),
        ("description", fresh.as_str()),
        ("mcp_upstream_secret", "s3cret-other"),
    ];
    let new = [
        ("name", fresh.as_str()),
        ("hostname", host.as_str()),
        ("port", "19003"),
        ("asset_type", "mcp"),
        ("status", "online"),
    ];
    for (path, form) in [
        (format!("/assets/manage/{id}/edit"), &same[..]),
        ("/assets/manage/new".to_string(), &new[..]),
    ] {
        let said = flash_of(&post(app, &server, &f.admin, &path, form).await);
        assert!(said.contains("Nothing was saved"), "{path}: {said}");
    }
    for request in [
        server
            .put(&format!("/api/v1/assets/manage/{id}"))
            .json(&json!({ "description": fresh })),
        server
            .post("/api/v1/assets/manage")
            .json(&json!({"name": fresh, "hostname": host, "port": 19003, "asset_type": "mcp"})),
    ] {
        let answer = request
            .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
            .await;
        assert_eq!(answer.status_code().as_u16(), 503, "{}", answer.text());
    }
    use diesel::BoolExpressionMethods;
    let there: i64 = assets::table
        .filter(assets::name.eq(&fresh).or(assets::description.eq(&fresh)))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(there, 0);
    assert_eq!(config_of(app, &asset).await, before);
    test_db::cleanup(&mut conn).await;
}

/// A database that fails is not a missing right nor a missing account: an
/// agent that opens a visit reads a server error, and a person who takes a
/// contestation reads "try again".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_user_that_cannot_be_read_is_not_said_missing() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_who").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
    let (row, _) = contested(app, &mut conn, f.admin.user.id).await;
    let needle = "SELECT \"users\".\"id\" FROM \"users\" WHERE (\"users\".\"uuid\" = $1)";
    // Already known to `run_to_end`: the read lost below is the page's own.
    let uuid = f.admin.user.uuid.to_string();
    let known = vauban_web::services::session_termination::decided_by(&app.app_state, &uuid).await;
    assert_eq!(known, Some(f.admin.user.id));

    let mut state = app.app_state.clone();
    state.config.mcp.enabled = true;
    let relay = Relay::before(&mut state, needle, Lost::Statement).await;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let answer = server
        .post("/api/v1/mcp/sessions")
        .json(&json!({ "asset_id": asset.uuid, "justification": "read the tickets" }))
        .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
        .await;
    relay.assert_lost("open");
    assert_eq!(answer.status_code().as_u16(), 500, "{}", answer.text());

    let mut state = app.app_state.clone();
    let relay = Relay::before(&mut state, needle, Lost::Statement).await;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/sessions/mcp/contestations/{}/claim", row.uuid);
    let said = flash_of(&post(app, &server, &f.admin, &path, &[]).await);
    relay.assert_lost("claim");
    assert!(said.contains("The database did not answer"), "{said}");

    let visit = row.session_uuid;
    let contest = format!("/sessions/{visit}/contest");
    let one = |step: &str| format!("/sessions/mcp/contestations/{}/{step}", row.uuid);
    let note = [
        ("resolution_note", "read again"),
        ("open_reason", "I need this access"),
    ];
    let session = "FROM \"proxy_sessions\" WHERE (\"proxy_sessions\".\"uuid\" = $1)";
    for (path, needle) in [
        (contest.clone(), needle),
        (contest, session),
        (one("uphold"), needle),
        (one("overturn"), needle),
        (String::new(), needle),
    ] {
        let mut state = app.app_state.clone();
        let relay = Relay::before(&mut state, needle, Lost::Statement).await;
        let server = TestServer::new(build_test_router(state)).unwrap();
        let answer = if path.is_empty() {
            server
                .get(&format!("/sessions/mcp/contestations/{}", row.uuid))
                .add_header(COOKIE, format!("access_token={}", f.admin.token))
                .await
        } else {
            post(app, &server, &f.admin, &path, &note).await
        };
        relay.assert_lost(&path);
        let said = flash_of(&answer);
        assert!(
            said.contains("The database did not answer"),
            "{path}: {said}"
        );
    }

    // The API: a failure of ours, not an unknown user.
    let mut state = app.app_state.clone();
    state.config.mcp.enabled = true;
    let needle = "SELECT \"users\".\"id\" FROM \"users\" WHERE (\"users\".\"uuid\" = $1)";
    let relay = Relay::before(&mut state, needle, Lost::Statement).await;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let body = json!({"asset_id": asset.uuid, "justification": "read the reports"});
    let r = crate::web::mcp_gaps_e2e_test::hop1(&server, app, &f.admin, body).await;
    relay.assert_lost(&r.text());
    assert_eq!(r.status_code().as_u16(), 500, "{}", r.text());

    // The Connect page, for the server and for the user.
    for needle in [
        "FROM \"assets\" WHERE ((\"assets\".\"uuid\" = $1)",
        "SELECT \"users\".\"id\", \"users\".\"is_active\"",
    ] {
        let mut state = app.app_state.clone();
        state.config.mcp.enabled = true;
        let relay = Relay::before(&mut state, needle, Lost::Statement).await;
        let server = TestServer::new(build_test_router(state)).unwrap();
        let csrf = app.generate_csrf_token();
        let answer = connect(&server, &f.admin, asset.uuid, &csrf, &csrf, "read it all").await;
        relay.assert_lost(needle);
        let said = crate::web::mcp_gaps_e2e_test::toast(&answer);
        assert!(said.contains("Database unavailable"), "{needle}: {said}");
    }
    test_db::cleanup(&mut conn).await;
}

/// The audit refuses the second group of a server made over the API: what was
/// announced is corrected, and no connection waits for the audit meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_refused_join_corrects_its_lines_without_a_connection() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let (f, g) = (fixture(app, "la_j1").await, fixture(app, "la_j2").await);
    let mut state = app.app_state.clone();
    state.config.assets.allow_multiple_groups_per_asset = true;
    state.vault_client = Some(fake_vault());
    state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
    let pool = state.db_pool.clone();
    let held: Arc<std::sync::Mutex<Vec<usize>>> = Arc::default();
    let seen = Arc::clone(&held);
    let joins = std::sync::atomic::AtomicUsize::new(0);
    let log = crate::common::fake_audit_deciding(&mut state, move |kind, line| {
        if line.contains("\"applied\":false") {
            let now = pool.status();
            seen.lock().unwrap().push(now.size - now.available);
            return true;
        }
        *kind != AuditEventType::AssetGroupMemberAdded || joins.fetch_add(1, Ordering::SeqCst) == 0
    });
    let server = TestServer::new(build_test_router(state)).unwrap();
    let fresh = unique_name("la-join");
    let answer = server
        .post("/api/v1/assets/manage")
        .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
        .json(
            &json!({"name": fresh, "hostname": format!("{fresh}.example.test"),
                "port": 19003, "asset_type": "mcp", "group_ids": [f.ag_id, g.ag_id]}),
        )
        .await;
    assert_eq!(answer.status_code().as_u16(), 503, "{}", answer.text());
    let back = second_thoughts(&log);
    // The first join and the server; the refused one is in no log.
    assert_eq!(back.len(), 2, "{back:?}");
    assert_eq!(*held.lock().unwrap(), [0, 0], "connections kept");
    let made = assets::table.filter(assets::name.eq(&fresh)).count();
    assert_eq!(made.get_result::<i64>(&mut conn).await.unwrap(), 0);
    test_db::cleanup(&mut conn).await;
}

/// The name of an MCP server that does not fit as it is stored (`&` counts
/// for five) is the caller's mistake: 400 before the audit log hears of it,
/// not an outage a script tries again for ever.
#[tokio::test]
#[serial]
async fn limit_a_server_name_too_long_once_stored_is_refused_first() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_name").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
    let mut state = app.app_state.clone();
    state.vault_client = Some(fake_vault());
    let log = crate::common::fake_audit_deciding(&mut state, |_, _| true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let id = uuid::Uuid::new_v4().simple().to_string();
    for (name, status) in [
        (format!("{id}{}&", "x".repeat(67)), 400),
        (format!("{id}{}&", "x".repeat(63)), 200),
    ] {
        for edit in [true, false] {
            let name = if edit {
                name.clone()
            } else {
                name.replacen('x', "y", 1)
            };
            let request = if edit {
                server
                    .put(&format!("/api/v1/assets/manage/{}", asset.uuid))
                    .json(&json!({ "name": name }))
            } else {
                server
                    .post("/api/v1/assets/manage")
                    .json(&json!({"name": name,
                    "hostname": format!("{id}.example.test"), "port": 19004,
                    "asset_type": "mcp", "group_ids": [f.ag_id]}))
            };
            let r = request
                .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
                .await;
            assert_eq!(r.status_code().as_u16(), status, "{edit}: {}", r.text());
        }
        assert_eq!(all_lines(&log).is_empty(), status == 400);
    }

    // The pages say the same, first.
    let before = all_lines(&log).len();
    let long = format!("{id}{}&", "z".repeat(67));
    let edit = format!("/assets/manage/{}/edit", asset.uuid);
    for path in ["/assets/manage/new", edit.as_str()] {
        let form = [
            ("name", long.as_str()),
            ("hostname", asset.hostname.as_str()),
            ("port", "19004"),
            ("asset_type", "mcp"),
            ("status", "online"),
        ];
        let said = flash_of(&post(app, &server, &f.admin, path, &form).await);
        assert!(said.contains("at most 100 characters"), "{path}: {said}");
    }
    assert_eq!(all_lines(&log).len(), before, "nothing announced");

    // A write the database gives up is not the caller's mistake.
    let mut hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    let request = server
        .put(&format!("/api/v1/assets/manage/{}", asset.uuid))
        .json(&json!({"description": "given up"}))
        .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key));
    let give_up = async {
        hold.cancel_waiter("UPDATE").await;
        hold.commit().await;
    };
    let (r, ()) = tokio::join!(async { request.await }, give_up);
    assert_eq!(r.status_code().as_u16(), 500, "{}", r.text());
    test_db::cleanup(&mut conn).await;
}

/// An edit whose answer is lost, over a row somebody else changed since:
/// nobody can tell, and the audit log says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_edit_lost_under_another_is_unknown() {
    use vauban_web::services::mcp_lost_answer::Fate;
    use vauban_web::services::mcp_rule_audit::RuleChange;
    let app = TestApp::spawn().await;
    let f = fixture(app, "la_other").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let now = chrono::Utc::now() + chrono::Duration::hours(1);
    let before = now - chrono::Duration::hours(2);
    let change =
        RuleChange::server_edited(asset.uuid, (before, now), &f.admin.user.uuid.to_string());
    change.announce(&state).await.unwrap();
    let lost = diesel::result::Error::BrokenTransactionManager;
    let fate = change
        .fate(&state, &vauban_web::error::AppError::Database(lost))
        .await;
    assert!(matches!(fate, Fate::Unknown));
    assert_told(&log, Lost::AnswerThenAll, "edit").await;
}

/// A server is taken out of its group and the database refuses for good: the
/// line is corrected, and the page says it was not done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_refused_removal_from_a_group_is_corrected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_out").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let mut hold = crate::common::RowHold::take(app, "assets", asset.id).await;
    hold.lock_rows(
        "SELECT * FROM asset_asset_groups WHERE asset_id = ",
        asset.id,
    )
    .await;
    let id = asset.uuid.to_string();
    let form = [("asset_uuid", id.as_str())];
    let path = format!("/assets/manage/groups/{}/remove-asset", f.ag_uuid);
    let refuse = async {
        hold.cancel_waiter("DELETE").await;
        hold.commit().await;
    };
    let (answer, ()) = tokio::join!(post(app, &server, &f.admin, &path, &form), refuse);
    let said = flash_of(&answer);
    assert!(said.contains("Failed to remove asset from group"), "{said}");
    let back = second_thoughts(&log);
    assert_eq!(back.len(), 1, "{back:?}");
    assert_eq!(back[0]["applied"], false);
    test_db::cleanup(&mut conn).await;
}

/// An asset of another protocol is announced like an MCP server, by the page
/// as by the API, and a refusal is corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_asset_of_any_protocol_is_announced() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "la_ssh").await;
    let mut state = app.app_state.clone();
    state.vault_client = Some(fake_vault());
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let key = app.api_key_header(&f.admin.api_key);
    let name = unique_name("la-ssh");
    let host = format!("{name}.example.test");
    let body = json!({"name": name, "hostname": host, "port": 22, "asset_type": "ssh"});
    let make = || {
        server
            .post("/api/v1/assets/manage")
            .json(&body)
            .add_header(AUTHORIZATION, key.clone())
    };
    let made = make().await;
    assert_eq!(made.status_code().as_u16(), 200, "{}", made.text());
    let id = made.json::<Value>()["uuid"].as_str().unwrap().to_string();
    assert_eq!(make().await.status_code().as_u16(), 409, "the same name");
    let edited = server
        .put(&format!("/api/v1/assets/manage/{id}"))
        .json(&json!({"description": "edited"}))
        .add_header(AUTHORIZATION, key.clone())
        .await;
    assert_eq!(edited.status_code().as_u16(), 200, "{}", edited.text());
    let other = unique_name("la-page");
    let there = format!("{other}.example.test");
    let form = [
        ("name", other.as_str()),
        ("hostname", there.as_str()),
        ("port", "22"),
        ("asset_type", "ssh"),
        ("status", "online"),
        ("ssh_username", "ops"),
        ("ssh_auth_type", "password"),
        ("ssh_password", "hunter-2-long"),
    ];
    let page = post(app, &server, &f.admin, "/assets/manage/new", &form).await;
    assert!(
        flash_of(&page).contains("created successfully"),
        "{}",
        flash_of(&page)
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while lines_of(&log, AuditEventType::AssetCreated).len() < 4
        || lines_of(&log, AuditEventType::AssetUpdated).is_empty()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "{:?}",
            all_lines(&log)
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // Made, refused and corrected, made by the page.
    assert_eq!(lines_of(&log, AuditEventType::AssetCreated).len(), 4);
    assert_eq!(lines_of(&log, AuditEventType::AssetUpdated).len(), 1);
    let back = second_thoughts(&log);
    assert_eq!(back.len(), 1, "{:?}", all_lines(&log));
    assert_eq!(back[0]["applied"], false);
    test_db::cleanup(&mut conn).await;
}

/// Without a vault, a new secret is refused by the edit page and nothing is
/// written; a key to forward identities is not made at an open either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_no_secret_is_kept_without_a_vault() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "la_novault").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
    let mut state = app.app_state.clone();
    state.vault_client = None;
    let _log = fake_audit(&mut state, true);
    let none = vauban_web::services::rule_revoke::revoke_sessions_for_rule_change;
    assert_eq!(none(&state, "a rule of no group", &[], None).await, 0);
    let server = TestServer::new(build_test_router(state.clone())).unwrap();
    let port = asset.port.to_string();
    let form = [
        ("name", asset.name.as_str()),
        ("hostname", asset.hostname.as_str()),
        ("port", port.as_str()),
        ("status", "online"),
        ("mcp_upstream_secret", "sk-not-sealed"),
    ];
    let path = format!("/assets/manage/{}/edit", asset.uuid);
    let answer = post(app, &server, &f.admin, &path, &form).await;
    let said = flash_of(&answer);
    assert!(!said.is_empty() && !said.contains("updated"), "{said}");
    let config: Value = assets::table
        .filter(assets::id.eq(asset.id))
        .select(assets::connection_config)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(config, asset.connection_config);

    // A vault that answers no more: refused too.
    let (side, peer) = shared::ipc::IpcChannel::pair().unwrap();
    let (read, write) = (side.read_fd(), side.write_fd());
    std::mem::forget(side);
    drop(peer);
    let mut away = state.clone();
    away.vault_client = Some(vauban_web::ipc::VaultCryptoClient::new(read, write).unwrap());
    let server = TestServer::new(build_test_router(away)).unwrap();
    let said = flash_of(&post(app, &server, &f.admin, &path, &form).await);
    assert!(!said.is_empty() && !said.contains("updated"), "{said}");
    let config: Value = assets::table
        .filter(assets::id.eq(asset.id))
        .select(assets::connection_config)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(config, asset.connection_config);

    let forwards = json!({"mcp_forward_identity": true});
    let kept = vauban_web::services::mcp_identity_key::seal_missing_identity_key(
        &state,
        asset.id,
        &asset.uuid,
        &forwards,
    )
    .await
    .unwrap();
    assert_eq!(kept, forwards, "no key is kept unsealed");
}

/// An access grant is revoked, then shortened, while the database loses the
/// statement about its open MCP visit: the page says so, and the visit
/// follows as soon as the database answers. One opened since stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_grant_revoked_during_an_outage_still_ends_its_visits() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for (step, needle, says) in [
        (
            "revoke",
            "\"session_type\" = $3",
            "open sessions end as soon as it does",
        ),
        (
            "duration",
            "UPDATE proxy_sessions v",
            "open sessions follow as soon as it does",
        ),
    ] {
        test_db::cleanup(&mut conn).await;
        let f = fixture(app, "la_grant").await;
        let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
        let owner = crate::fixtures::create_simple_user(&mut conn, &unique_name("la_owner")).await;
        crate::fixtures::setup_approval_rule(&mut conn, owner, asset.id).await;
        diesel::sql_query(format!(
            "UPDATE access_rules SET allowed_protocols = ARRAY['mcp'] WHERE user_group_id IN \
             (SELECT group_id FROM user_groups WHERE user_id = {owner})"
        ))
        .execute(&mut conn)
        .await
        .unwrap();
        let grant =
            crate::fixtures::create_approved_session(&mut conn, owner, asset.id, Some(7200)).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(grant)))
            .set(proxy_sessions::session_type.eq("mcp"))
            .execute(&mut conn)
            .await
            .unwrap();
        let mut visits = Vec::new();
        for (kind, later) in [("mcp", 0), ("mcp", 60), ("ssh", 0)] {
            let (id, visit) = crate::fixtures::create_test_session_with_uuid(
                &mut conn, owner, asset.id, kind, "active",
            )
            .await;
            diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
                .set((
                    proxy_sessions::created_at
                        .eq(chrono::Utc::now() + chrono::Duration::seconds(later)),
                    proxy_sessions::expires_at.eq(None::<chrono::DateTime<chrono::Utc>>),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
            visits.push(visit);
        }
        let mut state = app.app_state.clone();
        let relay = Relay::before(&mut state, needle, Lost::Statement).await;
        let server = TestServer::new(build_test_router(state)).unwrap();
        let form = [
            ("reason", "contract ended"),
            ("duration_value", "30"),
            ("duration_unit", "minutes"),
        ];
        let path = format!("/sessions/approvals/{grant}/{step}");
        let said = flash_of(&post(app, &server, &f.admin, &path, &form).await);
        relay.assert_lost(&format!("{step}: {said}"));
        assert!(said.contains(says), "{step}: {said}");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let rows = loop {
            let mut rows = Vec::new();
            for visit in &visits {
                let row: (String, Option<chrono::DateTime<chrono::Utc>>) = proxy_sessions::table
                    .filter(proxy_sessions::uuid.eq(visit))
                    .select((proxy_sessions::status, proxy_sessions::expires_at))
                    .first(&mut conn)
                    .await
                    .unwrap();
                rows.push(row);
            }
            let done = if step == "revoke" {
                rows[0].0 == "terminated"
            } else {
                rows[0].1.is_some()
            };
            if done {
                break rows;
            }
            assert!(std::time::Instant::now() < deadline, "{step}: {rows:?}");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        if step == "revoke" {
            assert_eq!(rows[1].0, "active", "opened since the revocation");
            assert_eq!(rows[2].0, "active", "another protocol");
        } else {
            assert!(
                rows[..2]
                    .iter()
                    .all(|r| r.0 == "active" && r.1 == rows[0].1),
                "{rows:?}"
            );
            assert_eq!(rows[2], ("active".to_string(), None), "another protocol");
        }
    }
    test_db::cleanup(&mut conn).await;
}
