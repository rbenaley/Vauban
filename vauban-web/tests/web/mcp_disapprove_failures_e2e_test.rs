//! A Disapprove that cannot land takes nothing away (MCP Arch §13.5).
//!
//! The catalogue write is a compare-and-swap: when it keeps losing to
//! another writer, or the asset disappears under it, or a read before it
//! fails, the tool stays approved and the administrator is told.
use axum::http::header::COOKIE;
use axum_test::TestServer;
use serial_test::serial;
use vauban_web::models::asset::CONFIG_CAS_ATTEMPTS;
use vauban_web::services::mcp_discover::{ToolCatalogStatus, catalog_from_config};

use super::mcp_rule_prune_e2e_test::{Fixture, catalogue, cookie, fixture, mcp_asset};
use crate::common::{
    RowHold, TestApp, build_test_router, config_of, flash_of, lose_asset_writes, test_db,
};

async fn disapprove(server: &TestServer, app: &TestApp, f: &Fixture, path: &str) -> String {
    let csrf = app.generate_csrf_token();
    let r = server
        .post(path)
        .add_header(COOKIE, cookie(&f.admin, &csrf))
        .form(&[("csrf_token", csrf.as_str()), ("tool_name", "purge")])
        .await;
    assert!(matches!(r.status_code().as_u16(), 302 | 303));
    flash_of(&r)
}

fn status_of(cfg: &serde_json::Value, tool: &str) -> Option<ToolCatalogStatus> {
    catalog_from_config(cfg)
        .into_iter()
        .find(|t| t.name == tool)
        .unwrap()
        .status
}

fn server(app: &TestApp) -> TestServer {
    TestServer::new(build_test_router(app.app_state.clone())).unwrap()
}

/// Battle: a disapproval whose write loses every compare-and-swap. The
/// tool stays approved and the administrator is asked to try again.
#[tokio::test]
#[serial]
async fn battle_a_disapproval_that_keeps_losing_its_write_takes_nothing_away() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "dis_cas").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["purge", "read"], true)).await;
    let path = format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid);
    let server = server(app);

    let hold = RowHold::take(app, "assets", asset.id).await;
    let other = lose_asset_writes(hold, app, asset.id, CONFIG_CAS_ATTEMPTS);
    let (flash, ()) = tokio::join!(disapprove(&server, app, &f, &path), other);

    assert!(
        flash.contains("The asset changed while the disapproval was being saved"),
        "{flash}"
    );
    assert_eq!(
        status_of(&config_of(app, &asset).await, "purge"),
        Some(ToolCatalogStatus::Approved)
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A disapproval whose write fails (the asset is removed while the write
/// waits for its row): the administrator is told.
#[tokio::test]
#[serial]
async fn a_disapproval_whose_write_fails_is_reported() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "dis_dbw").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["purge"], true)).await;
    let path = format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid);
    let server = server(app);

    let mut hold = RowHold::take(app, "assets", asset.id).await;
    let other = async {
        use diesel_async::RunQueryDsl;
        hold.wait_for_waiter("UPDATE \"assets\"").await;
        diesel::sql_query("DELETE FROM assets WHERE id = $1")
            .bind::<diesel::sql_types::Integer, _>(asset.id)
            .execute(hold.conn())
            .await
            .unwrap();
        hold.commit().await;
    };
    let (flash, ()) = tokio::join!(disapprove(&server, app, &f, &path), other);

    assert!(flash.contains("Failed to save the disapproval"), "{flash}");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A disapproval whose list of the visits granted the tool fails on a
/// database error: nothing is written, the tool stays approved.
#[tokio::test]
#[serial]
async fn a_disapproval_whose_visit_list_fails_takes_nothing_away() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "dis_dbr").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["purge"], true)).await;
    let path = format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid);
    let server = server(app);

    let mut lock = RowHold::lock_table(app, "proxy_sessions").await;
    let other = async {
        lock.cancel_waiter("SELECT \"proxy_sessions\"").await;
        lock.commit().await;
    };
    let (flash, ()) = tokio::join!(disapprove(&server, app, &f, &path), other);
    assert!(flash.contains("Database error"), "{flash}");
    assert_eq!(
        status_of(&config_of(app, &asset).await, "purge"),
        Some(ToolCatalogStatus::Approved)
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}
