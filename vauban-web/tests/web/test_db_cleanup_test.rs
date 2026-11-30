//! The shared test cleanup leaves no user behind.
//!
//! It used to delete users named `test_%` only. Users under any other
//! name stayed, one to two thousand per run, until a search capped at
//! 50 rows no longer returned the user a test had just created.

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
