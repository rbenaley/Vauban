//! E2E -- "Valid from" / "Valid until" on the MCP access-rule form: a
//! date that cannot be read refuses the form, it is never "no end".
use axum::http::header::{COOKIE, LOCATION};
use axum_test::TestResponse;
use chrono::{DateTime, Duration, Utc};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serial_test::serial;
use uuid::Uuid;
use vauban_web::schema::access_rules;

use crate::common::{TestApp, flash_of, test_db};
use crate::fixtures::unique_name;
use crate::web::mcp_rule_prune_e2e_test::{cookie, fixture, pg, rule};

/// "Valid until" that cannot be read was saved as "no end". The MCP form
/// now refuses it, on create and on edit, and writes nothing.
#[tokio::test]
#[serial]
async fn attack_an_unreadable_end_date_never_becomes_no_end() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gate_date").await;
    let mut conn = app.get_conn().await;
    let rules = async |conn: &mut AsyncPgConnection| -> Vec<(Uuid, Option<DateTime<Utc>>)> {
        access_rules::table
            .filter(access_rules::user_group_id.eq(f.ug_id))
            .select((access_rules::uuid, access_rules::valid_until))
            .load(conn)
            .await
            .unwrap()
    };
    let post = async |url: &str, name: &str, field: &str, date: &str| {
        let csrf = app.generate_csrf_token();
        let (ug, ag) = (f.ug_id.to_string(), f.ag_id.to_string());
        app.server
            .post(url)
            .add_header(
                COOKIE,
                format!("{}; vbn_tz=Europe/Paris", cookie(&f.admin, &csrf)),
            )
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", name),
                ("user_group_id", ug.as_str()),
                ("asset_group_id", ag.as_str()),
                ("is_active", "true"),
                (field, date),
            ])
            .await
    };
    let to = |r: &TestResponse| {
        r.headers()
            .get(LOCATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.split("?draft=1").next())
            .unwrap_or_default()
            .to_string()
    };
    // 02:30 on 2027-03-28 does not exist in Paris; the others are garbage.
    let bad = ["2027-03-28T02:30", "2027-02-30T10:00", "tomorrow"];
    let new = "/sessions/mcp/access/new";
    for field in ["valid_from", "valid_until"] {
        for date in bad {
            let r = post("/sessions/mcp/access", &unique_name("date"), field, date).await;
            assert_eq!(to(&r), new, "{field}={date}");
            assert!(
                flash_of(&r).contains("Nothing was saved"),
                "{}",
                flash_of(&r)
            );
        }
    }
    assert!(rules(&mut conn).await.is_empty(), "no rule was created");

    let uuid = rule(app, &f, (pg(&[]), None, None)).await;
    let edit = format!("/sessions/mcp/access/{uuid}/edit");
    let end = Utc::now() + Duration::days(3);
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(uuid)))
        .set(access_rules::valid_until.eq(end))
        .execute(&mut conn)
        .await
        .unwrap();
    let kept = rules(&mut conn).await;
    for date in bad {
        let r = post(&edit, &unique_name("date"), "valid_until", date).await;
        assert_eq!(to(&r), edit, "{date}");
    }
    assert_eq!(rules(&mut conn).await, kept, "the end date is unchanged");

    // A readable date is saved, in the browser's time zone.
    post(
        &edit,
        &unique_name("date"),
        "valid_until",
        "2027-07-01T12:00",
    )
    .await;
    let saved = rules(&mut conn).await[0].1.unwrap();
    assert_eq!(saved.to_rfc3339(), "2027-07-01T10:00:00+00:00");

    // The detail page says it, and says when an approval is required.
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(uuid)))
        .set(access_rules::require_approval.eq(true))
        .execute(&mut conn)
        .await
        .unwrap();
    let page = app
        .server
        .get(&format!("/sessions/mcp/access/{uuid}"))
        .add_header(COOKIE, cookie(&f.admin, "x"))
        .await
        .text();
    assert!(page.contains("2027-07-01"), "the end date is shown");
    assert!(page.contains("Approval required before a visit opens"));

    test_db::cleanup(&mut conn).await;
}
