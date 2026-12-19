//! MySQL and PostgreSQL in the access rule forms.
//!
//! Two protocols of their own, offered only while the SQL listener is
//! on. A field forged while it is off is refused, and a rule that
//! already carries a SQL protocol keeps it across an edit made then.
use axum::http::header::COOKIE;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serial_test::serial;

use crate::common::{TestApp, test_db};
use crate::fixtures::{
    create_admin_user, create_test_access_rule, create_test_asset_group, create_test_vauban_group,
    unique_name,
};
use vauban_web::schema::{access_rules, asset_groups, vauban_groups};

async fn group_ids(conn: &mut AsyncPgConnection, tag: &str) -> (i32, i32) {
    let ug = create_test_vauban_group(conn, &unique_name(&format!("{tag}_ug"))).await;
    let ag = create_test_asset_group(conn, &unique_name(&format!("{tag}_ag"))).await;
    let ug_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(ug))
        .select(vauban_groups::id)
        .first(conn)
        .await
        .expect("user group");
    let ag_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(ag))
        .select(asset_groups::id)
        .first(conn)
        .await
        .expect("asset group");
    (ug_id, ag_id)
}

async fn protocols_of(conn: &mut AsyncPgConnection, name: &str) -> Option<Vec<String>> {
    let stored: Option<Vec<Option<String>>> = access_rules::table
        .filter(access_rules::name.eq(name))
        .select(access_rules::allowed_protocols)
        .first(conn)
        .await
        .ok();
    stored.map(|v| {
        let mut out: Vec<String> = v.into_iter().flatten().collect();
        out.sort();
        out
    })
}

async fn post_rule(app: &TestApp, token: &str, path: &str, body: serde_json::Value) -> u16 {
    let csrf = app.generate_csrf_token();
    let mut body = body;
    body["csrf_token"] = serde_json::Value::String(csrf.clone());
    app.server
        .post(path)
        .add_header(
            COOKIE,
            format!("access_token={token}; __vauban_csrf={csrf}"),
        )
        .form(&body)
        .await
        .status_code()
        .as_u16()
}

#[tokio::test]
#[serial]
async fn rule_forms_offer_the_sql_protocols_only_when_the_listener_is_on() {
    let on = TestApp::spawn_database().await;
    let mut conn = on.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &on.auth_service, &unique_name("db_rule_adm")).await;
    let page = |app: &'static TestApp| {
        let token = admin.token.clone();
        async move {
            app.server
                .get("/assets/access/new")
                .add_header(COOKIE, format!("access_token={token}"))
                .await
                .text()
        }
    };
    let html = page(on).await;
    assert!(html.contains("name=\"allowed_mysql\""));
    assert!(html.contains("name=\"allowed_postgres\""));
    assert!(html.contains("one does not grant the other"));
    // The administrator is told what sharing a SQL role means, where
    // the SQL protocols are granted.
    assert!(html.contains("data-testid=\"sql-shared-role-notice\""));
    assert!(html.contains("see and stop each other"));
    assert!(html.contains("an asset with a SQL role of its own"));
    // The SFTP listener is another switch.
    assert!(!html.contains("name=\"allowed_sftp\""));

    for off in [TestApp::spawn().await, TestApp::spawn_sftp().await] {
        let html = page(off).await;
        assert!(!html.contains("name=\"allowed_mysql\""));
        assert!(!html.contains("name=\"allowed_postgres\""));
        assert!(!html.contains("sql-shared-role-notice"));
    }

    test_db::cleanup(&mut conn).await;
}

/// Each engine is ticked on its own, and neither is implied by SSH or
/// by the other.
#[tokio::test]
#[serial]
async fn rule_carries_exactly_the_sql_protocols_ticked() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("db_rule_adm")).await;
    for (ticked, expected) in [
        (vec!["allowed_postgres"], vec!["postgres"]),
        (vec!["allowed_mysql"], vec!["mysql"]),
        (
            vec!["allowed_mysql", "allowed_postgres"],
            vec!["mysql", "postgres"],
        ),
        (
            vec!["allowed_ssh", "allowed_postgres"],
            vec!["postgres", "ssh"],
        ),
        (vec!["allowed_ssh"], vec!["ssh"]),
    ] {
        // One rule per pair of groups: each case gets its own pair.
        let (ug, ag) = group_ids(&mut conn, "db_rule").await;
        let name = unique_name("db-rule");
        let mut body = serde_json::json!({
            "name": name,
            "user_group_id": ug,
            "asset_group_id": ag,
            "is_active": "true",
            "priority": "5",
        });
        for field in &ticked {
            body[*field] = serde_json::Value::String("true".into());
        }
        let status = post_rule(app, &admin.token, "/assets/access", body).await;
        assert!(status == 303 || status == 302, "{ticked:?}: {status}");
        assert_eq!(
            protocols_of(&mut conn, &name).await,
            Some(expected.iter().map(|s| s.to_string()).collect()),
            "{ticked:?}"
        );
    }

    test_db::cleanup(&mut conn).await;
}

/// With the listener off the checkboxes are not shown; a request that
/// sends them all the same creates nothing.
#[tokio::test]
#[serial]
async fn attack_forged_sql_protocol_while_the_listener_is_off_is_rejected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("db_rule_adm")).await;
    let (ug, ag) = group_ids(&mut conn, "db_forged").await;
    for field in ["allowed_mysql", "allowed_postgres"] {
        let name = unique_name("db-forged");
        let mut body = serde_json::json!({
            "name": name,
            "user_group_id": ug,
            "asset_group_id": ag,
            "allowed_ssh": "true",
            "is_active": "true",
            "priority": "5",
        });
        body[field] = serde_json::Value::String("true".into());
        post_rule(app, &admin.token, "/assets/access", body).await;
        assert_eq!(
            protocols_of(&mut conn, &name).await,
            None,
            "{field}: no rule is created"
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// A rule that carries a SQL protocol keeps it when it is edited
/// while the listener is off, and loses it only when an administrator
/// unticks it with the listener on.
#[tokio::test]
#[serial]
async fn sql_protocols_of_a_rule_survive_an_edit_made_with_the_listener_off() {
    let on = TestApp::spawn_database().await;
    let off = TestApp::spawn().await;
    let mut conn = on.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &on.auth_service, &unique_name("db_rule_adm")).await;
    let ug = create_test_vauban_group(&mut conn, &unique_name("db_keep_ug")).await;
    let ag = create_test_asset_group(&mut conn, &unique_name("db_keep_ag")).await;
    let rule = create_test_access_rule(&mut conn, &ug, &ag, &["ssh", "postgres", "mysql"]).await;
    let (ug_id, ag_id): (i32, i32) = access_rules::table
        .filter(access_rules::uuid.eq(rule))
        .select((access_rules::user_group_id, access_rules::asset_group_id))
        .first(&mut conn)
        .await
        .expect("rule");
    let name = unique_name("db-keep");
    let edit = |ticked: Vec<&'static str>| {
        let mut body = serde_json::json!({
            "name": name,
            "user_group_id": ug_id,
            "asset_group_id": ag_id,
            "is_active": "true",
            "priority": "5",
        });
        for field in ticked {
            body[field] = serde_json::Value::String("true".into());
        }
        body
    };
    let path = format!("/assets/access/{rule}/edit");

    // Listener off: the page hides the two checkboxes, the edit sends
    // SSH only, and the two SQL protocols are kept.
    let html = off
        .server
        .get(&format!("/assets/access/{rule}/edit"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(!html.contains("name=\"allowed_postgres\""));
    let status = post_rule(off, &admin.token, &path, edit(vec!["allowed_ssh"])).await;
    assert!(status == 303 || status == 302, "{status}");
    assert_eq!(
        protocols_of(&mut conn, &name).await,
        Some(vec![
            "mysql".to_string(),
            "postgres".to_string(),
            "ssh".to_string()
        ])
    );

    // Listener on: the page shows them ticked, and unticking one
    // removes exactly that one.
    let html = on
        .server
        .get(&format!("/assets/access/{rule}/edit"))
        .add_header(COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(html.contains(r#"name="allowed_postgres" value="true" checked"#));
    assert!(html.contains(r#"name="allowed_mysql" value="true" checked"#));
    post_rule(
        on,
        &admin.token,
        &path,
        edit(vec!["allowed_ssh", "allowed_postgres"]),
    )
    .await;
    assert_eq!(
        protocols_of(&mut conn, &name).await,
        Some(vec!["postgres".to_string(), "ssh".to_string()])
    );

    test_db::cleanup(&mut conn).await;
}
