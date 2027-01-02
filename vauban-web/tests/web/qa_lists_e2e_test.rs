//! What the lists and the dashboard say, and what they can filter.

use axum::http::header::{COOKIE, LOCATION};
use chrono::{Duration, Utc};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use vauban_web::models::session::{SessionStatus, SessionType};
use vauban_web::schema::{proxy_sessions as ps, users};
use vauban_web::services::anomalies::unrecorded_recent_sessions;

use crate::common::{TestApp, test_db};
use crate::fixtures::{
    create_admin_user, create_simple_ssh_asset, create_test_session, unique_name,
};

async fn page(app: &TestApp, token: &str, path: &str) -> String {
    let page = app
        .server
        .get(path)
        .add_header(COOKIE, format!("access_token={token}"))
        .await;
    assert_eq!(page.status_code(), 200, "{path}");
    page.text()
}

/// BUG-1: only a session somebody was connected to, and that is over, had
/// something to record.
#[tokio::test]
#[serial]
async fn e2e_only_a_session_that_took_place_can_lack_its_recording() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("anomaly")).await;
    let asset = create_simple_ssh_asset(&mut conn, &unique_name("anomaly"), admin.user.id).await;
    let count = async || {
        let found = unrecorded_recent_sessions(&app.db_pool, Utc::now(), Duration::days(30)).await;
        found.iter().map(|a| a.count).sum::<u64>()
    };
    // (status, connected, ended)
    for (status, connected, ended) in [
        ("expired", false, true),
        ("rejected", false, false),
        ("disconnected", false, true),
        ("approved", false, false),
        ("active", true, false),
    ] {
        let id = create_test_session(&mut conn, admin.user.id, asset, "ssh", status).await;
        diesel::update(ps::table.find(id))
            .set((
                ps::connected_at.eq(connected.then(Utc::now)),
                ps::disconnected_at.eq(ended.then(Utc::now)),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(count().await, 0, "{status}");
    }
    create_test_session(&mut conn, admin.user.id, asset, "ssh", "disconnected").await;
    assert_eq!(
        count().await,
        1,
        "one that took place, without its recording"
    );
    // Long over: the retention may have removed it.
    diesel::update(ps::table.filter(ps::connected_at.is_not_null()))
        .set(ps::disconnected_at.eq(Utc::now() - Duration::days(31)))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(count().await, 0);
    test_db::cleanup(&mut conn).await;
}

/// BUG-3, BUG-4, BUG-5: each row of a list can be filtered, each filter finds
/// its rows, an empty answer says why, and the count of a tab is the whole.
#[tokio::test]
#[serial]
async fn e2e_every_row_has_its_filter_and_the_counts_are_whole() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("filters")).await;
    let name = unique_name("filters");
    let asset = create_simple_ssh_asset(&mut conn, &name, admin.user.id).await;

    let html = page(app, &admin.token, "/sessions?status=failed").await;
    assert!(html.contains("No session matches these filters."));
    let html = page(app, &admin.token, "/sessions").await;
    assert!(html.contains("Nobody has opened a session yet."));

    for status in ["failed", "suspended"] {
        create_test_session(&mut conn, admin.user.id, asset, "ssh", status).await;
        let html = page(app, &admin.token, &format!("/sessions?status={status}")).await;
        assert!(html.contains(&name), "{status}");
    }
    for (list, filter) in [("/sessions", "type"), ("/sessions/recordings", "format")] {
        let html = page(app, &admin.token, &format!("{list}?{filter}=mcp")).await;
        let option = "<option value=\"mcp\" selected>";
        assert!(html.contains(option), "{list}");
    }

    // A request in any state is one of its author's.
    for (n, status) in SessionStatus::ALL.iter().enumerate() {
        if status.as_str().contains('_') {
            continue;
        }
        let id = create_test_session(&mut conn, admin.user.id, asset, "ssh", status.as_str()).await;
        diesel::update(ps::table.find(id))
            .set((
                ps::justification.eq(format!("request {n}")),
                ps::session_type.eq(SessionType::Ssh),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let filter = format!("/sessions/my-requests?status={}", status.as_str());
        let html = page(app, &admin.token, &filter).await;
        assert!(html.contains(&format!("request {n}")), "{status:?}");
    }
    // More than a page of them: the tab counts them all.
    for _ in 0..25 {
        let id = create_test_session(&mut conn, admin.user.id, asset, "ssh", "expired").await;
        diesel::update(ps::table.find(id))
            .set(ps::justification.eq("one more request"))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let all: i64 = ps::table
        .filter(ps::justification.is_not_null())
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(all > 30);
    let html = page(app, &admin.token, "/sessions/my-requests").await;
    assert!(html.contains(&format!("text-xs font-medium\">{all}</span>")));

    // The oldest first page of the approvals is not waiting for anybody.
    let html = page(app, &admin.token, "/sessions/approvals").await;
    assert!(html.contains("All requests") && !html.contains("Awaiting your decision"));
    test_db::cleanup(&mut conn).await;
}

/// An initial password typed twice, and not the same: no account.
#[tokio::test]
#[serial]
async fn attack_an_account_with_a_mistyped_password_is_rejected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("typo")).await;
    let csrf = app.generate_csrf_token();
    for (again, made) in [
        ("Initial-Passw0rd-tyop", 0i64),
        ("Initial-Passw0rd-typo", 1),
    ] {
        let name = unique_name("typed");
        let answer = app
            .server
            .post("/accounts/users")
            .add_header(
                COOKIE,
                format!("access_token={}; __vauban_csrf={csrf}", admin.token),
            )
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("username", &name),
                ("email", &format!("{name}@example.com")),
                ("password", "Initial-Passw0rd-typo"),
                ("password_confirm", again),
                ("is_active", "on"),
            ])
            .await;
        assert_eq!(answer.status_code(), 303);
        let back = answer.headers()[LOCATION].to_str().unwrap().to_string();
        assert_eq!(back.ends_with("/new"), made == 0, "{back}");
        let count: i64 = users::table
            .filter(users::username.eq(&name))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(count, made);
    }
    test_db::cleanup(&mut conn).await;
}

/// F529, F530: one element opens the notification socket, apart from the page,
/// and a link that is only an icon has a name.
#[test]
fn a_page_opens_each_socket_once_and_names_its_icons() {
    fn walk(dir: &std::path::Path, all: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, all);
            } else {
                let text = std::fs::read_to_string(&path).unwrap();
                all.push((path.display().to_string(), text));
            }
        }
    }
    let mut pages = Vec::new();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    walk(&dir, &mut pages);
    let icon = regex::Regex::new(
        r#"(?s)<a [^>]*>\s*<svg(?:[^<]|<(?:/?(?:path|circle|g|rect)|[^/a]))*</svg>\s*</a>"#,
    )
    .unwrap();
    for (path, text) in &pages {
        let notifications = text.matches("ws-connect=\"/ws/notifications\">").count();
        assert_eq!(
            notifications,
            usize::from(path.ends_with("base.html")),
            "{path}"
        );
        for link in icon.find_iter(text) {
            let named = ["aria-label=", "sr-only", "title="];
            let link = link.as_str();
            assert!(named.iter().any(|n| link.contains(n)), "{path}: {link}");
        }
    }
}
