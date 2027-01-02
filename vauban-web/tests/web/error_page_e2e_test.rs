//! BUG-6, BUG-24: a refusal is a page for a person and JSON for a program, with
//! the same status and the same sentence.

use axum::http::header::{ACCEPT, CONTENT_TYPE, COOKIE};
use axum_test::TestResponse;
use serial_test::serial;

use crate::common::TestApp;
use crate::fixtures::{create_admin_user, create_test_user, unique_name};

const BROWSER: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

async fn get(app: &TestApp, token: &str, path: &str, accept: &str) -> TestResponse {
    app.server
        .get(path)
        .add_header(COOKIE, format!("access_token={token}"))
        .add_header(ACCEPT, accept)
        .await
}

fn kind(answer: &TestResponse) -> String {
    let kind = answer.headers().get(CONTENT_TYPE);
    kind.map(|k| k.to_str().unwrap().to_string())
        .unwrap_or_default()
}

#[tokio::test]
#[serial]
async fn e2e_a_refusal_is_a_page_for_a_person_and_json_for_a_program() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let name = unique_name("refused");
    let user = create_test_user(&mut conn, &app.auth_service, &name).await;
    let cases = [
        ("/nothing-here", 404, "There is no such page."),
        ("/access-rules", 404, "There is no such page."),
        (
            "/sessions",
            403,
            "Only administrators can view all sessions",
        ),
        ("/accounts/users", 403, "users:read"),
        ("/assets/manage", 403, "assets:manage"),
    ];
    for (path, status, sentence) in cases {
        let page = get(app, &user.token, path, BROWSER).await;
        assert_eq!(page.status_code(), status, "{path}");
        assert!(kind(&page).starts_with("text/html"), "{path}");
        let html = page.text();
        assert!(html.contains("<h1"), "{path}");
        assert!(html.contains(sentence), "{path}: {html}");
        // As well protected as any page.
        for header in ["content-security-policy", "x-content-type-options"] {
            assert!(page.headers().contains_key(header), "{path} {header}");
        }

        let program = get(app, &user.token, path, "*/*").await;
        assert_eq!(program.status_code(), status, "{path}");
        let said: serde_json::Value = program.json();
        assert!(said["error"].as_str().unwrap().contains(sentence), "{path}");
        assert_eq!(said["status"], status);

        // A fragment is put in a page that is already there.
        let fragment = app
            .server
            .get(path)
            .add_header(COOKIE, format!("access_token={}", user.token))
            .add_header(ACCEPT, BROWSER)
            .add_header("HX-Request", "true")
            .await;
        assert!(!kind(&fragment).starts_with("text/html"), "{path}");
    }
}

/// The API answers JSON whatever it is asked for, and a page that is fine is
/// left alone.
#[tokio::test]
#[serial]
async fn the_api_and_the_good_pages_are_left_alone() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let name = unique_name("error_api");
    let admin = create_admin_user(&mut conn, &app.auth_service, &name).await;
    let answer = get(app, &admin.token, "/api/v1/nothing-here", BROWSER).await;
    assert_eq!(answer.status_code(), 404);
    assert!(
        kind(&answer).starts_with("application/json"),
        "{}",
        kind(&answer)
    );
    let page = get(app, &admin.token, "/sessions", BROWSER).await;
    assert_eq!(page.status_code(), 200);
    assert!(page.text().contains("ws-status") || page.text().contains("Sessions"));
}

/// SECURITY: what an address says it is looking for is not markup in the page,
/// and an unknown address tells nothing of whether one is logged in.
#[tokio::test]
#[serial]
async fn attack_markup_in_an_address_is_rejected() {
    let app = TestApp::spawn().await;
    let answer = app
        .server
        .get("/%3Cscript%3Ealert(1)%3C/script%3E")
        .add_header(ACCEPT, BROWSER)
        .await;
    assert_eq!(answer.status_code(), 404);
    assert!(!answer.text().contains("<script>alert"));
}

/// An address the pages give leads somewhere. One that did not was taken for
/// the home page, and nobody saw it.
#[tokio::test]
#[serial]
async fn e2e_every_address_written_in_a_page_exists() {
    fn walk(dir: &std::path::Path, all: &mut String) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, all);
            } else {
                all.push_str(&std::fs::read_to_string(path).unwrap());
            }
        }
    }
    let mut pages = String::new();
    let templates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    walk(&templates, &mut pages);
    let whole = regex::Regex::new(r#"href="(/[a-z][a-z0-9/-]*)""#).unwrap();
    let addresses: std::collections::BTreeSet<&str> = whole
        .captures_iter(&pages)
        .map(|c| c.get(1).unwrap().as_str())
        .filter(|a| !a.starts_with("/static/"))
        .collect();
    assert!(addresses.len() > 20, "{addresses:?}");

    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let name = unique_name("links");
    let admin = create_admin_user(&mut conn, &app.auth_service, &name).await;
    for address in addresses {
        let answer = get(app, &admin.token, address, BROWSER).await;
        // Found, whatever this installation lets it show.
        let said = answer.text();
        assert!(!said.contains("There is no such page."), "{address}");
    }
}
