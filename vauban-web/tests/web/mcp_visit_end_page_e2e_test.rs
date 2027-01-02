//! The page of an MCP visit says why it ended, to those who may read it.

use axum::http::header::COOKIE;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use uuid::Uuid;
use vauban_web::schema::proxy_sessions;

use super::mcp_gaps_e2e_test::mcp_asset;
use crate::common::{TestApp, test_db};
use crate::fixtures::{create_test_session_with_access, create_test_user, unique_name};

async fn page(app: &TestApp, token: &str, uuid: Uuid) -> String {
    app.server
        .get(&format!("/sessions/{uuid}"))
        .add_header(COOKIE, format!("access_token={token}"))
        .await
        .text()
}

type End<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>);

async fn end(app: &TestApp, uuid: Uuid, kind: &str, by: Option<i32>, (why, actor, did): End<'_>) {
    let mut conn = app.get_conn().await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(uuid)))
        .set((
            proxy_sessions::session_type.eq(kind),
            proxy_sessions::status.eq("terminated"),
            proxy_sessions::disconnected_at.eq(chrono::Utc::now()),
            proxy_sessions::termination_reason.eq(why),
            proxy_sessions::decision_actor.eq(actor),
            proxy_sessions::decision_id.eq(did),
            proxy_sessions::decision_by_id.eq(by),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
}

/// The subject reads why the visit ended, who ended it and the decision to
/// contest; zero bytes and commands, which nobody counts, are not shown.
#[tokio::test]
#[serial]
async fn e2e_the_page_of_an_ended_visit_says_why() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("end_page")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (_, uuid, _) =
        create_test_session_with_access(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let open = page(app, &user.token, uuid).await;
    assert!(open.contains("Timing &amp; Statistics") || open.contains("Timing & Statistics"));
    assert!(!open.contains("Why it ended") && !open.contains("Commands Count"));

    let flood = (Some("refusal_flood"), None, None);
    end(app, uuid, "mcp", None, flood).await;
    let html = page(app, &user.token, uuid).await;
    assert!(html.contains("Too many of its calls were refused"));
    assert!(!html.contains("refusal_flood") && !html.contains("Ended by"));

    let did = "D-7f3b2c1e-0000-4000-8000-000000000001";
    let cut = (
        Some("access_revoked"),
        Some("system:mcp_recheck"),
        Some(did),
    );
    end(app, uuid, "mcp", None, cut).await;
    let html = page(app, &user.token, uuid).await;
    for expected in ["Access was withdrawn", "Ended by", did] {
        assert!(html.contains(expected), "{expected}");
    }

    // The user's own end is nobody's decision.
    let own = (Some("owner_ended"), Some("user:1"), Some(did));
    end(app, uuid, "mcp", Some(user.user.id), own).await;
    let html = page(app, &user.token, uuid).await;
    assert!(html.contains("Ended by its own user") && !html.contains(did));

    // The other protocols say why too, and have no decision. A terminal is a
    // stream: nobody counted its commands.
    end(app, uuid, "ssh", None, cut).await;
    let html = page(app, &user.token, uuid).await;
    for expected in ["Bytes Sent", "Why it ended", "Access was withdrawn"] {
        assert!(html.contains(expected), "{expected}");
    }
    assert!(!html.contains("Commands Count") && !html.contains(did));
    test_db::cleanup(&mut conn).await;
}

/// Attack: another user learns nothing, and neither a stored code nor the
/// name of a rule or markup in a reason reaches the page.
#[tokio::test]
#[serial]
async fn attack_the_end_of_a_visit_is_not_told_to_others_nor_raw() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("end_own")).await;
    let other = create_test_user(&mut conn, &app.auth_service, &unique_name("end_oth")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let (_, uuid, _) =
        create_test_session_with_access(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let sentence = shared::access_rule_revoke::sentence("<b>Night shift</b>");
    for reason in [sentence.as_str(), "<script>x</script>"] {
        end(app, uuid, "mcp", None, (Some(reason), None, None)).await;
        let html = page(app, &user.token, uuid).await;
        assert!(html.contains("Why it ended"));
        assert!(!html.contains("Night shift") && !html.contains("<script>x"));
        assert!(!page(app, &other.token, uuid).await.contains("Why it ended"));
    }
    test_db::cleanup(&mut conn).await;
}
