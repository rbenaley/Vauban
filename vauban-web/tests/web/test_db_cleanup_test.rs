//! The shared test cleanup leaves nothing of a test behind.
//!
//! It used to delete users named `test_%` and groups named `test-%`
//! only. Rows under any other name stayed, thousands per run, until a
//! search capped at 50 rows no longer returned the row a test had just
//! created. The mail outbox was never emptied at all.

use crate::common::{TestApp, test_db};
use crate::fixtures::{create_admin_user, create_simple_user, unique_name};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use serial_test::serial;

#[tokio::test]
#[serial]
async fn cleanup_deletes_users_whatever_their_name() {
    use vauban_web::schema::users;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;

    // Names a `test_%` filter does not catch.
    create_admin_user(&mut conn, &app.auth_service, &unique_name("admin_xss_grp")).await;
    create_simple_user(&mut conn, &unique_name("e2e_other")).await;
    create_simple_user(&mut conn, &unique_name("test_named")).await;
    let before: i64 = users::table.count().get_result(&mut conn).await.unwrap();
    assert_eq!(before, 3);

    test_db::cleanup(&mut conn).await;
    let after: i64 = users::table.count().get_result(&mut conn).await.unwrap();
    assert_eq!(after, 0, "no user survives the cleanup");
}

/// Groups and the mail outbox are emptied too. The two virtual asset
/// groups seeded by the migrations stay.
#[tokio::test]
#[serial]
async fn cleanup_deletes_groups_and_the_outbox_and_keeps_the_virtual_groups() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;

    async fn count(conn: &mut diesel_async::AsyncPgConnection, sql: &str) -> i64 {
        #[derive(diesel::QueryableByName)]
        struct N {
            #[diesel(sql_type = diesel::sql_types::BigInt)]
            n: i64,
        }
        diesel::sql_query(sql)
            .get_result::<N>(conn)
            .await
            .expect("count")
            .n
    }
    let virtual_groups = count(
        &mut conn,
        "SELECT count(*) AS n FROM asset_groups WHERE kind <> 'static'",
    )
    .await;
    assert!(
        virtual_groups >= 1,
        "the migrations seed the virtual groups"
    );

    // Names the old `test-%` filter did not catch.
    let user_id = create_simple_user(&mut conn, &unique_name("other_named")).await;
    crate::fixtures::create_simple_ssh_asset(&mut conn, &unique_name("noise-asset"), user_id).await;
    for statement in [
        "INSERT INTO vauban_groups (uuid, name, source) \
         VALUES (gen_random_uuid(), 'noise-ug-' || gen_random_uuid(), 'local')",
        "INSERT INTO asset_groups (uuid, name, slug, kind, color, icon) \
         VALUES (gen_random_uuid(), 'noise-ag', 'noise-ag-' || gen_random_uuid(), \
                 'static', '#000000', 'server')",
    ] {
        diesel::sql_query(statement)
            .execute(&mut conn)
            .await
            .expect("insert a group");
    }
    assert!(count(&mut conn, "SELECT count(*) AS n FROM vauban_groups").await >= 1);
    assert!(
        count(
            &mut conn,
            "SELECT count(*) AS n FROM asset_groups WHERE kind = 'static'"
        )
        .await
            >= 1
    );

    test_db::cleanup(&mut conn).await;
    for (what, sql) in [
        ("user groups", "SELECT count(*) AS n FROM vauban_groups"),
        ("memberships", "SELECT count(*) AS n FROM user_groups"),
        (
            "static asset groups",
            "SELECT count(*) AS n FROM asset_groups WHERE kind = 'static'",
        ),
        ("mail outbox", "SELECT count(*) AS n FROM email_outbox"),
        ("assets", "SELECT count(*) AS n FROM assets"),
        ("users", "SELECT count(*) AS n FROM users"),
    ] {
        assert_eq!(count(&mut conn, sql).await, 0, "{what} left behind");
    }
    assert_eq!(
        count(
            &mut conn,
            "SELECT count(*) AS n FROM asset_groups WHERE kind <> 'static'"
        )
        .await,
        virtual_groups,
        "the virtual groups are kept"
    );
}
