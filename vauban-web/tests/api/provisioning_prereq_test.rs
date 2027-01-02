//! What the provisioning API stands on: a deleted asset is reached by no
//! route, and no answer repeats a submitted value.

use axum::http::header::{AUTHORIZATION, COOKIE};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::json;
use serial_test::serial;
use uuid::Uuid;

use crate::common::{TestApp, provisioning_mocks as mocks, test_db};
use crate::fixtures::{
    TestUser, create_admin_user, create_test_rdp_asset, create_test_ssh_asset, unique_name,
};

async fn admin(app: &TestApp, conn: &mut AsyncPgConnection) -> TestUser {
    create_admin_user(conn, &app.auth_service, &unique_name("prereq_admin")).await
}

async fn mark_deleted(conn: &mut AsyncPgConnection, asset: Uuid) {
    use vauban_web::schema::assets;
    diesel::update(assets::table.filter(assets::uuid.eq(asset)))
        .set((
            assets::is_deleted.eq(true),
            assets::deleted_at.eq(chrono::Utc::now()),
        ))
        .execute(conn)
        .await
        .expect("mark the asset deleted");
}

async fn config_of(conn: &mut AsyncPgConnection, asset: Uuid) -> serde_json::Value {
    use vauban_web::schema::assets;
    assets::table
        .filter(assets::uuid.eq(asset))
        .select(assets::connection_config)
        .first(conn)
        .await
        .expect("read connection_config")
}

#[tokio::test]
#[serial]
async fn attack_update_of_a_deleted_asset_is_rejected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let user = admin(app, &mut conn).await;
    let asset = create_test_ssh_asset(&mut conn, "deleted-put").await.asset;
    mark_deleted(&mut conn, asset.uuid).await;

    let response = app
        .server
        .put(&format!("/api/v1/assets/manage/{}", asset.uuid))
        .add_header(AUTHORIZATION, app.api_key_header(&user.api_key))
        .json(&json!({ "description": "written after deletion" }))
        .await;
    assert_eq!(response.status_code().as_u16(), 404, "{}", response.text());
}

/// Every admin operation that talks to the target reads the asset
/// first: none of them may reach the target of a deleted one.
#[tokio::test]
#[serial]
async fn attack_no_target_of_a_deleted_asset_is_contacted() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let user = admin(app, &mut conn).await;
    let csrf = app.generate_csrf_token();
    let cookie = format!("access_token={}; __vauban_csrf={csrf}", user.token);

    let ssh = create_test_ssh_asset(&mut conn, "deleted-ssh").await.asset;
    let rdp = create_test_rdp_asset(&mut conn, "deleted-rdp").await.asset;
    for asset in [&ssh, &rdp] {
        mocks::present(&asset.hostname, &unique_name("identity"));
        mark_deleted(&mut conn, asset.uuid).await;
    }
    let before = mocks::proxy_contacts(&ssh.hostname) + mocks::proxy_contacts(&rdp.hostname);

    for path in [
        format!("/assets/manage/{}/fetch-host-key", ssh.uuid),
        format!("/assets/manage/{}/test-key-auth", ssh.uuid),
        format!("/assets/manage/{}/push-public-key", ssh.uuid),
        format!("/assets/manage/{}/fetch-rdp-cert", rdp.uuid),
    ] {
        let response = app
            .server
            .post(&path)
            .add_header(COOKIE, &cookie)
            .form(&[("csrf_token", csrf.as_str()), ("password", "one-shot")])
            .await;
        let trigger = response
            .headers()
            .get("HX-Trigger")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            trigger.contains("Asset not found"),
            "{path}: {} {trigger} {}",
            response.status_code(),
            response.text()
        );
    }
    assert_eq!(
        before,
        mocks::proxy_contacts(&ssh.hostname) + mocks::proxy_contacts(&rdp.hostname)
    );
}

/// The write that follows a round trip to the target checks again: the
/// asset may have been deleted meanwhile.
#[tokio::test]
#[serial]
async fn attack_pin_written_after_a_deletion_is_rejected() {
    use vauban_web::models::asset::{ConfigPatch, patch_connection_config};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let asset = create_test_ssh_asset(&mut conn, "deleted-pin").await.asset;
    let patch = ConfigPatch::new().set("ssh_host_key", "ssh-ed25519 AAAA");

    mark_deleted(&mut conn, asset.uuid).await;
    let before = config_of(&mut conn, asset.uuid).await;
    let written = patch_connection_config(&mut conn, asset.uuid, &patch)
        .await
        .expect("statement");
    assert_eq!(written, 0);
    assert_eq!(config_of(&mut conn, asset.uuid).await, before);
}

/// A value sent in the wrong field, or refused by a rule, is not in the
/// answer: it may be a secret.
#[tokio::test]
#[serial]
async fn attack_submitted_values_are_not_quoted_in_refusals() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let user = admin(app, &mut conn).await;
    let secret = "S3cr3t-value-in-the-wrong-field";
    let too_long = format!("{secret}{}", "x".repeat(300));

    let bodies = [
        json!({ "name": "n", "hostname": "h.contoso.com", "asset_type": secret }),
        json!({ "name": "n", "hostname": "h.contoso.com", "asset_type": "ssh", "port": secret }),
        json!({ "name": too_long, "hostname": "h.contoso.com", "asset_type": "ssh" }),
        json!({ "name": "n", "hostname": too_long, "asset_type": "ssh" }),
        json!(secret),
    ];
    for body in bodies {
        let response = app
            .server
            .post("/api/v1/assets/manage")
            .add_header(AUTHORIZATION, app.api_key_header(&user.api_key))
            .json(&body)
            .await;
        let status = response.status_code().as_u16();
        assert!((400..500).contains(&status), "{status}");
        assert!(!response.text().contains(secret), "{}", response.text());
    }

    // The rule is named, so the client can correct the field.
    let response = app
        .server
        .post("/api/v1/assets/manage")
        .add_header(AUTHORIZATION, app.api_key_header(&user.api_key))
        .json(&json!({ "name": too_long, "hostname": "h.contoso.com", "asset_type": "ssh" }))
        .await;
    assert!(
        response.text().contains("name (length)"),
        "{}",
        response.text()
    );
}

/// The mock vault is a vault: it seals, opens what it sealed, and can
/// be down.
#[tokio::test]
#[serial]
async fn the_mock_vault_seals_opens_and_fails() {
    let app = TestApp::spawn_provisioning().await;
    let vault = app.app_state.vault_client.clone().expect("mock vault");
    let first = vault
        .encrypt("credentials_ssh", "pass|word")
        .await
        .expect("seal");
    let second = vault
        .encrypt("credentials_ssh", "pass|word")
        .await
        .expect("seal");
    assert_ne!(first, second);
    assert!(shared::vault_envelope::is_vault_envelope(&first));
    assert!(!first.contains("pass"));
    let clear = vault
        .decrypt("credentials_ssh", &first)
        .await
        .expect("open");
    assert_eq!(clear.as_str(), "pass|word");

    let outage = mocks::VaultOutage::start();
    assert!(vault.encrypt("credentials_ssh", "x").await.is_err());
    drop(outage);
    assert!(vault.encrypt("credentials_ssh", "x").await.is_ok());
}
