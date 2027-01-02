//! A migration can be taken back while there are rows it allowed.

use diesel::{ExpressionMethods, QueryDsl, sql_query};
use diesel_async::{AsyncConnection, RunQueryDsl, SimpleAsyncConnection};
use serial_test::serial;
use vauban_web::schema::assets;

use crate::common::TestApp;
use crate::fixtures::{create_simple_admin_user, create_simple_ssh_asset, unique_name};

/// `20260817000000` is taken back without losing an asset: the migration before
/// it allows the same types. Everything is undone at the end.
#[tokio::test]
#[serial]
async fn e2e_the_industrial_profiles_can_be_taken_back_and_no_asset_goes() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_simple_admin_user(&mut conn, &unique_name("down")).await;
    let left = conn
        .transaction::<Vec<String>, diesel::result::Error, _>(|conn| {
            Box::pin(async move {
                // Later migrations are taken back before this one, and their
                // rows with them.
                sql_query("DELETE FROM assets WHERE asset_type IN ('mysql', 'postgres')")
                    .execute(conn)
                    .await?;
                let mut made = Vec::new();
                for kind in [
                    "ssh",
                    "mcp",
                    "iacs_modbus",
                    "iacs_enip",
                    "iacs_bacnet_sc",
                    "iacs_dnp3",
                    "iacs_iec61850",
                ] {
                    let id = create_simple_ssh_asset(conn, &unique_name(kind), admin).await;
                    let typed = format!("UPDATE assets SET asset_type = '{kind}' WHERE id = {id}");
                    sql_query(typed).execute(conn).await?;
                    made.push(id);
                }
                const DOWN: &str = include_str!(
                    "../../../vauban-db/migrations/20260817000000_iacs_protocol_profiles/down.sql"
                );
                const UP: &str = include_str!(
                    "../../../vauban-db/migrations/20260817000000_iacs_protocol_profiles/up.sql"
                );
                conn.batch_execute(DOWN).await?;
                let mut left: Vec<String> = assets::table
                    .filter(assets::id.eq_any(&made))
                    .select(diesel::dsl::sql::<diesel::sql_types::Text>("asset_type"))
                    .load(conn)
                    .await?;
                left.sort();
                conn.batch_execute(UP).await?;
                // The one before it takes the types away, and their assets.
                sql_query(
                    "DELETE FROM proxy_sessions WHERE session_type NOT IN ('ssh', 'rdp', 'iacs_tunnel', 'mcp')",
                )
                .execute(conn)
                .await?;
                const DOWN_MCP: &str =
                    include_str!("../../../vauban-db/migrations/20260726000000_mcp_asset/down.sql");
                conn.batch_execute(DOWN_MCP).await?;
                let mut then: Vec<String> = assets::table
                    .filter(assets::id.eq_any(&made))
                    .select(diesel::dsl::sql::<diesel::sql_types::Text>("asset_type"))
                    .load(conn)
                    .await?;
                then.sort();
                left.push("then".into());
                left.extend(then);
                // Nothing of this is kept.
                Err::<Vec<String>, _>(diesel::result::Error::QueryBuilderError(
                    left.join(",").into(),
                ))
            })
        })
        .await;
    let said = left.expect_err("rolled back").to_string();
    let all = "iacs_bacnet_sc,iacs_dnp3,iacs_enip,iacs_iec61850,iacs_modbus,mcp,ssh,\
               then,iacs_modbus,ssh";
    assert!(said.ends_with(all), "{said}");
}
