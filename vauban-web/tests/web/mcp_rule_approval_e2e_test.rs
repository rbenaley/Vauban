//! E2E -- "Require approval before connection" on the MCP access-rule
//! form: set and removed from the page, shown where the other rules show
//! it, named in the audit, and applied to the next open.
use axum::http::header::{COOKIE, LOCATION};
use axum_test::{TestResponse, TestServer};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;
use vauban_web::AppState;
use vauban_web::models::asset::Asset;
use vauban_web::schema::access_rules;

use crate::common::{TestApp, build_test_router, flash_of, test_db};
use crate::fixtures::{TestUser, create_admin_user, create_test_user, unique_name};
use crate::web::mcp_gaps_e2e_test::{MockProxy, cookie, grant, hop1, mcp_asset};
use crate::web::mcp_handler_paths_e2e_test::{access_failing, bare, rules_rw};

struct Scene {
    admin: TestUser,
    user: TestUser,
    asset: Asset,
    rule: Uuid,
    groups: (i32, i32),
}

async fn scene(app: &TestApp, label: &str) -> Scene {
    let mut conn = app.get_conn().await;
    let auth = &app.auth_service;
    let admin = create_admin_user(&mut conn, auth, &unique_name(&format!("{label}_a"))).await;
    let user = create_test_user(&mut conn, auth, &unique_name(label)).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let rule = grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let groups = access_rules::table
        .filter(access_rules::uuid.eq(rule))
        .select((access_rules::user_group_id, access_rules::asset_group_id))
        .first(&mut conn)
        .await
        .unwrap();
    Scene {
        admin,
        user,
        asset,
        rule,
        groups,
    }
}

/// Post the rule form as the browser does: an unticked box is not sent.
async fn save(
    app: &TestApp,
    server: &TestServer,
    who: &TestUser,
    path: &str,
    (ug, ag): (i32, i32),
    ticked: bool,
    good_csrf: bool,
) -> TestResponse {
    let csrf = app.generate_csrf_token();
    let sent = if good_csrf { csrf.as_str() } else { "forged" };
    let (ug, ag) = (ug.to_string(), ag.to_string());
    let name = unique_name("approval rule");
    let mut form = vec![
        ("csrf_token", sent),
        ("name", name.as_str()),
        ("user_group_id", ug.as_str()),
        ("asset_group_id", ag.as_str()),
        ("is_active", "true"),
        ("mcp_tool_mode[echo]", "allow"),
    ];
    if ticked {
        form.push(("require_approval", "true"));
    }
    server
        .post(path)
        .add_header(COOKIE, cookie(who, &csrf))
        .form(&form)
        .await
}

async fn required(app: &TestApp, rule: Uuid) -> bool {
    access_rules::table
        .filter(access_rules::uuid.eq(rule))
        .select(access_rules::require_approval)
        .first(&mut app.get_conn().await)
        .await
        .unwrap()
}

async fn page(server: &TestServer, who: &TestUser, path: &str) -> String {
    server
        .get(path)
        .add_header(COOKIE, cookie(who, "x"))
        .await
        .text()
}

/// The state of the box on a form page.
fn box_ticked(html: &str) -> bool {
    let from = html
        .find(r#"name="require_approval""#)
        .expect("the form has the box");
    let tag = &html[from..from + html[from..].find('>').unwrap()];
    tag.contains("checked")
}

async fn open(app: &TestApp, server: &TestServer, s: &Scene) -> u16 {
    hop1(
        server,
        app,
        &s.user,
        json!({"asset_id": s.asset.uuid, "justification": "open after the edit"}),
    )
    .await
    .status_code()
    .as_u16()
}

/// Web state whose audit events are kept, each acknowledged.
fn audited(mut state: AppState) -> (AppState, std::sync::mpsc::Receiver<String>) {
    use shared::messages::Message;
    let (web_side, audit_side) = shared::ipc::IpcChannel::pair().unwrap();
    let client =
        vauban_web::ipc::AuditClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = std::sync::Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    state.audit_client = Some(client);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        while let Ok(msg) = audit_side.recv() {
            if let Message::AuditEvent {
                timestamp, details, ..
            } = msg
            {
                let _ = tx.send(details);
                let _ = audit_side.send(&Message::AuditAck { timestamp });
            }
        }
    });
    (state, rx)
}

/// The audit line of this rule's update.
async fn updated_line(rx: &std::sync::mpsc::Receiver<String>, rule: Uuid) -> Value {
    for _ in 0..500 {
        while let Ok(line) = rx.try_recv() {
            let v: Value = serde_json::from_str(&line).unwrap_or_default();
            if v["rule"] == rule.to_string() {
                return v;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("no audit line for the rule");
}

/// GIVEN a rule without the requirement, WHEN an administrator ticks the
/// box, THEN every page says so, the audit names the change and the next
/// open is refused; unticking it opens again.
#[tokio::test]
#[serial]
async fn the_box_on_the_mcp_rule_form_decides_whether_a_visit_needs_an_approval() {
    let app = TestApp::spawn().await;
    let s = scene(app, "rule_box").await;
    let proxy = MockProxy::spawn(None, None);
    let (state, audit) = audited(proxy.state(app));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let detail = format!("/sessions/mcp/access/{}", s.rule);
    let edit = format!("{detail}/edit");
    let list = "/sessions/mcp/access";
    let badge = |html: &str| {
        let row = html.find(&detail).expect("the rule is listed");
        let end = row + html[row..].find("</tr>").unwrap();
        html[row..end].contains(">Approval</span>")
    };

    assert!(!box_ticked(&page(&server, &s.admin, &edit).await));
    assert!(!badge(&page(&server, &s.admin, list).await));
    assert_eq!(open(app, &server, &s).await, 200);

    for (ticked, status, said) in [
        (true, 403, "Approval required before a visit opens"),
        (false, 200, "Not required"),
    ] {
        let r = save(app, &server, &s.admin, &edit, s.groups, ticked, true).await;
        assert!(flash_of(&r).contains("updated"), "{}", flash_of(&r));
        assert_eq!(required(app, s.rule).await, ticked);
        assert_eq!(box_ticked(&page(&server, &s.admin, &edit).await), ticked);
        assert_eq!(badge(&page(&server, &s.admin, list).await), ticked);
        assert!(page(&server, &s.admin, &detail).await.contains(said));
        assert_eq!(open(app, &server, &s).await, status, "ticked: {ticked}");
        assert_eq!(
            updated_line(&audit, s.rule).await["changes"]["require_approval"],
            json!({"before": !ticked, "after": ticked})
        );
    }

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The create form has the box, unticked, and saves it.
#[tokio::test]
#[serial]
async fn a_new_mcp_rule_requires_an_approval_only_when_the_box_is_ticked() {
    let app = TestApp::spawn().await;
    let s = scene(app, "rule_new").await;
    let server = &app.server;
    let new = page(server, &s.admin, "/sessions/mcp/access/new").await;
    assert!(!box_ticked(&new), "off by default");
    assert!(new.contains("Require approval before connection"));
    for ticked in [true, false] {
        // One rule per pair of groups: the one in the way goes first.
        diesel::delete(access_rules::table.filter(access_rules::user_group_id.eq(s.groups.0)))
            .execute(&mut app.get_conn().await)
            .await
            .unwrap();
        let path = "/sessions/mcp/access";
        let r = save(app, server, &s.admin, path, s.groups, ticked, true).await;
        let to = r.headers()[LOCATION].to_str().unwrap().to_string();
        let uuid = Uuid::parse_str(to.rsplit('/').next().unwrap()).expect("the new rule's page");
        assert_eq!(required(app, uuid).await, ticked);
    }

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Audit: creating or deleting an MCP rule left no line, and an edit named
/// only its tools. Each names who did it and what the rule grants.
#[tokio::test]
#[serial]
async fn attack_no_change_of_an_mcp_rule_goes_unaudited() {
    let app = TestApp::spawn().await;
    let s = scene(app, "rule_audit").await;
    let (state, audit) = audited(app.app_state.clone());
    let server = TestServer::new(build_test_router(state)).unwrap();
    let detail = format!("/sessions/mcp/access/{}", s.rule);

    // The form leaves the rule off and renames it.
    save(
        app,
        &server,
        &s.admin,
        &format!("{detail}/edit"),
        s.groups,
        true,
        true,
    )
    .await;
    let line = updated_line(&audit, s.rule).await;
    assert_eq!(
        line["changes"]["require_approval"],
        json!({"before": false, "after": true})
    );
    assert!(line["changes"]["name"]["after"].is_string(), "{line}");

    let csrf = app.generate_csrf_token();
    let gone = server
        .post(&format!("{detail}/delete"))
        .add_header(COOKIE, cookie(&s.admin, &csrf))
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(flash_of(&gone).contains("deleted"), "{}", flash_of(&gone));
    let line = updated_line(&audit, s.rule).await;
    assert_eq!(line["mcp_allowed_tools"], json!(["echo"]));
    assert_eq!(line["require_approval"], true);
    assert_eq!(line["user_group_id"], s.groups.0);

    let r = save(
        app,
        &server,
        &s.admin,
        "/sessions/mcp/access",
        s.groups,
        false,
        true,
    )
    .await;
    let to = r.headers()[LOCATION].to_str().unwrap().to_string();
    let new = Uuid::parse_str(to.rsplit('/').next().unwrap()).unwrap();
    let line = updated_line(&audit, new).await;
    assert_eq!(line["asset_group_id"], s.groups.1);
    assert_eq!(line["mcp_drift_iam"], "suspend_group");

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A forged request, or a user who may not edit rules, cannot remove the
/// requirement.
#[tokio::test]
#[serial]
async fn attack_the_requirement_is_not_removed_without_the_right() {
    let app = TestApp::spawn().await;
    let s = scene(app, "rule_forged").await;
    let edit = format!("/sessions/mcp/access/{}/edit", s.rule);
    save(app, &app.server, &s.admin, &edit, s.groups, true, true).await;
    assert!(required(app, s.rule).await);
    save(app, &app.server, &s.admin, &edit, s.groups, false, false).await;
    assert!(required(app, s.rule).await, "forged CSRF token");
    save(app, &app.server, &s.user, &edit, s.groups, false, true).await;
    assert!(required(app, s.rule).await, "no access_rules:write");

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Opens race the edit that starts to require an approval: whichever way
/// each one goes, none opens once the edit has been answered.
#[tokio::test]
#[serial]
async fn battle_no_visit_opens_once_the_requirement_is_saved() {
    let app = TestApp::spawn().await;
    let s = scene(app, "rule_battle").await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let edit = format!("/sessions/mcp/access/{}/edit", s.rule);
    let racing = futures_util::future::join_all((0..4).map(|_| open(app, &server, &s)));
    let (raced, _) = tokio::join!(
        racing,
        save(app, &server, &s.admin, &edit, s.groups, true, true)
    );
    assert!(
        raced.iter().all(|c| [200, 403, 409].contains(c)),
        "{raced:?}"
    );
    let after = futures_util::future::join_all((0..4).map(|_| open(app, &server, &s))).await;
    assert_eq!(after, [403; 4]);

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// What the rule grants: protocols, tools.
async fn granted(app: &TestApp, rule: Uuid) -> (Vec<Option<String>>, Option<Vec<Option<String>>>) {
    access_rules::table
        .filter(access_rules::uuid.eq(rule))
        .select((
            access_rules::allowed_protocols,
            access_rules::mcp_allowed_tools,
        ))
        .first(&mut app.get_conn().await)
        .await
        .unwrap()
}

/// GIVEN a database that fails while the approved tools are read, WHEN a
/// rule is saved, THEN nothing is saved and the page says to try again: it
/// read an empty catalogue, and saved the rule without its tools.
#[tokio::test]
#[serial]
async fn attack_an_unreadable_catalogue_never_empties_a_rule() {
    let app = TestApp::spawn().await;
    let s = scene(app, "rule_db").await;
    let before = granted(app, s.rule).await;
    let edit = format!("/sessions/mcp/access/{}/edit", s.rule);
    let count = || async {
        access_rules::table
            .count()
            .get_result::<i64>(&mut app.get_conn().await)
            .await
            .unwrap()
    };
    let rules = count().await;
    for path in [edit.as_str(), "/sessions/mcp/access"] {
        let mut hold = crate::common::RowHold::lock_table(app, "asset_asset_groups").await;
        let (r, ()) = tokio::join!(
            save(app, &app.server, &s.admin, path, s.groups, true, true),
            hold.cancel_waiter("SELECT"),
        );
        hold.commit().await;
        assert!(
            flash_of(&r)
                .contains("The approved tools could not be read. Nothing was saved, try again."),
            "{}",
            flash_of(&r)
        );
    }
    assert_eq!(granted(app, s.rule).await, before);
    assert!(!required(app, s.rule).await);
    assert_eq!(count().await, rules);

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Two rules never share their two groups: the edit form says so, as the
/// create form does.
#[tokio::test]
#[serial]
async fn a_rule_moved_onto_a_taken_pair_is_told_why() {
    let app = TestApp::spawn().await;
    let (one, two) = (scene(app, "pair_a").await, scene(app, "pair_b").await);
    let edit = format!("/sessions/mcp/access/{}/edit", one.rule);
    for path in [edit.as_str(), "/sessions/mcp/access"] {
        let r = save(app, &app.server, &one.admin, path, two.groups, false, true).await;
        assert!(
            flash_of(&r)
                .contains("A rule for this user group / asset group combination already exists"),
            "{}",
            flash_of(&r)
        );
    }

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The box counts for every protocol of the rule: the form names the
/// others when there are any.
#[tokio::test]
#[serial]
async fn the_form_of_a_mixed_rule_says_the_box_applies_to_all_of_it() {
    let app = TestApp::spawn().await;
    let s = scene(app, "rule_mixed").await;
    let edit = format!("/sessions/mcp/access/{}/edit", s.rule);
    let warned = "This rule also grants rdp, ssh: the box applies to those connections too.";
    assert!(
        !page(&app.server, &s.admin, &edit)
            .await
            .contains("This rule also grants")
    );
    let all: Vec<_> = ["mcp", "ssh", "rdp"].map(|p| Some(p.to_string())).into();
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(s.rule)))
        .set(access_rules::allowed_protocols.eq(all))
        .execute(&mut app.get_conn().await)
        .await
        .unwrap();
    assert!(page(&app.server, &s.admin, &edit).await.contains(warned));

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The general rule form knows neither MCP nor its tools. Posted for a
/// rule that grants MCP (a page opened before), it would strip both.
#[tokio::test]
#[serial]
async fn attack_the_general_rule_form_never_strips_mcp() {
    let app = TestApp::spawn().await;
    let s = scene(app, "rule_strip").await;
    let before = granted(app, s.rule).await;
    let csrf = app.generate_csrf_token();
    let (ug, ag) = (s.groups.0.to_string(), s.groups.1.to_string());
    let send = |server: &TestServer| {
        server
            .post(&format!("/assets/access/{}/edit", s.rule))
            .add_header(COOKIE, cookie(&s.admin, &csrf))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "an older page"),
                ("user_group_id", ug.as_str()),
                ("asset_group_id", ag.as_str()),
                ("allowed_ssh", "true"),
                ("is_active", "true"),
            ])
    };
    let r = send(&app.server).await;
    assert!(
        flash_of(&r).contains("This rule grants MCP: nothing was saved, edit it here"),
        "{}",
        flash_of(&r)
    );
    assert_eq!(
        r.headers()[LOCATION],
        format!("/sessions/mcp/access/{}/edit", s.rule).as_str()
    );
    assert_eq!(granted(app, s.rule).await, before);

    // A rule that cannot be read may grant MCP: nothing is saved either.
    let mut state = app.app_state.clone();
    state.access_client = access_failing(app, |r| {
        matches!(r, shared::messages::AccessRequest::GetAccessRule { .. })
    });
    let blind = bare(state, &s.admin, rules_rw());
    let r = send(&blind).await;
    assert!(
        flash_of(&r).contains("The rule could not be read: nothing was saved, try again"),
        "{}",
        flash_of(&r)
    );
    assert_eq!(granted(app, s.rule).await, before);

    // A rule without MCP is saved as before.
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(s.rule)))
        .set(access_rules::allowed_protocols.eq(vec![Some("ssh".to_string())]))
        .execute(&mut app.get_conn().await)
        .await
        .unwrap();
    let r = send(&app.server).await;
    assert!(flash_of(&r).contains("updated"), "{}", flash_of(&r));

    // A rule deleted meanwhile is said so.
    let mut conn = app.get_conn().await;
    diesel::delete(access_rules::table.filter(access_rules::uuid.eq(s.rule)))
        .execute(&mut conn)
        .await
        .unwrap();
    let r = send(&app.server).await;
    assert!(
        flash_of(&r).contains("Access rule not found"),
        "{}",
        flash_of(&r)
    );

    test_db::cleanup(&mut conn).await;
}
