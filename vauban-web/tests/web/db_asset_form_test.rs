//! SQL assets through the admin web forms.
//!
//! The forms and the API share one service (`services::db_route`);
//! these tests cover what is the form's own: the fields it sends, the
//! page that offers the SQL types only while the listener is on, the
//! edit round trip, and the guard on a gateway that is still in use.
use crate::common::{TestApp, test_db};
use crate::fixtures::{create_admin_user, create_test_ssh_asset, unique_name};
use axum::http::header::{COOKIE, LOCATION};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::json;
use serial_test::serial;
use vauban_web::models::asset::{Asset, AssetType};
use vauban_web::schema::assets;

const CA: &str = include_str!("../../../shared/tests/fixtures/db_test_ca.pem");
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGatewayKeyForTestsOnly00000000000000000000";

fn cookie(token: &str, csrf: &str) -> String {
    format!("access_token={token}; __vauban_csrf={csrf}")
}

async fn by_name(conn: &mut AsyncPgConnection, name: &str) -> Option<Asset> {
    assets::table
        .filter(assets::name.eq(name))
        .filter(assets::is_deleted.eq(false))
        .first::<Asset>(conn)
        .await
        .ok()
}

async fn gateway(conn: &mut AsyncPgConnection, tag: &str) -> Asset {
    let asset = create_test_ssh_asset(conn, &unique_name(tag)).await.asset;
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(json!({ "ssh_host_key": HOST_KEY })))
        .execute(conn)
        .await
        .expect("pin the host key");
    asset
}

struct Admin {
    token: String,
    csrf: String,
}

impl Admin {
    async fn post(&self, app: &TestApp, path: &str, fields: &[(&str, &str)]) -> (u16, String) {
        let mut form: Vec<(&str, &str)> = vec![("csrf_token", self.csrf.as_str())];
        form.extend_from_slice(fields);
        let response = app
            .server
            .post(path)
            .add_header(COOKIE, cookie(&self.token, &self.csrf))
            .form(&form)
            .await;
        let location = response
            .headers()
            .get(LOCATION)
            .or_else(|| response.headers().get("HX-Redirect"))
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();
        (response.status_code().as_u16(), location)
    }

    async fn get(&self, app: &TestApp, path: &str) -> String {
        app.server
            .get(path)
            .add_header(COOKIE, cookie(&self.token, &self.csrf))
            .await
            .text()
    }
}

async fn admin(app: &TestApp, conn: &mut AsyncPgConnection) -> Admin {
    let user = create_admin_user(conn, &app.auth_service, &unique_name("db_form_admin")).await;
    Admin {
        token: user.token,
        csrf: app.generate_csrf_token(),
    }
}

/// What the browser sends for a direct route, once the inputs the
/// route does not use are disabled.
fn direct(name: &str) -> Vec<(&str, &str)> {
    vec![
        ("name", name),
        ("hostname", "db01.contoso.com"),
        ("port", "5432"),
        ("asset_type", "postgres"),
        ("status", "online"),
        ("ssh_username", "app"),
        ("ssh_password", "role-secret"),
        ("db_route_mode", "direct_tls"),
        ("db_tls_server_name", "db01.contoso.com"),
        ("db_tls_ca_pem", ""),
        ("db_tls_cert_pin", ""),
        ("db_database", ""),
    ]
}

#[tokio::test]
#[serial]
async fn sql_assets_are_created_by_the_form_for_each_route() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = admin(app, &mut conn).await;
    let gw = gateway(&mut conn, "form-gw").await;
    let gw_uuid = gw.uuid.to_string();

    // Direct.
    let name = unique_name("pg-form-direct");
    let (status, location) = admin.post(app, "/assets/manage/new", &direct(&name)).await;
    assert_eq!(status, 303, "{location}");
    let asset = by_name(&mut conn, &name).await.expect("created");
    assert!(location.ends_with(&asset.uuid.to_string()), "{location}");
    assert_eq!(asset.asset_type, AssetType::Postgres);
    assert_eq!(asset.db_route_mode.as_deref(), Some("direct_tls"));
    assert_eq!(
        asset.db_tls_server_name.as_deref(),
        Some("db01.contoso.com")
    );
    assert_eq!(asset.ssh_gateway_asset_id, None);
    assert_eq!(asset.db_route_revision, Some(1));
    assert_eq!(asset.connection_username, "app");
    // The password of the role is kept, sealed or not, and no key of
    // another protocol is on the row.
    assert!(asset.connection_config.get("password").is_some());
    for foreign in ["auth_type", "private_key", "domain", "rdp_auth_mode"] {
        assert!(asset.connection_config.get(foreign).is_none(), "{foreign}");
    }

    // Through the gateway, MySQL, with a CA, a pin and a database.
    let name = unique_name("my-form-tunnel");
    let pin = "ab".repeat(32);
    let (status, location) = admin
        .post(
            app,
            "/assets/manage/new",
            &[
                ("name", &name),
                ("hostname", "10.0.0.5"),
                ("port", "3306"),
                ("asset_type", "mysql"),
                ("status", "online"),
                ("ssh_username", "app"),
                ("ssh_password", "role-secret"),
                ("db_route_mode", "ssh_tls"),
                ("db_gateway_asset_uuid", &gw_uuid),
                ("db_tls_server_name", "db.contoso.com"),
                ("db_tls_ca_pem", CA),
                ("db_tls_cert_pin", &pin),
                ("db_database", "appdb"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{location}");
    let asset = by_name(&mut conn, &name).await.expect("created");
    assert_eq!(asset.asset_type, AssetType::Mysql);
    assert_eq!(asset.ssh_gateway_asset_id, Some(gw.id));
    assert_eq!(asset.connection_config["db_tls_ca_pem"], CA.trim());
    assert_eq!(asset.connection_config["db_tls_cert_pin"], pin);
    assert_eq!(asset.connection_config["db_database"], "appdb");

    // Loopback: the TLS inputs are disabled, so they are not sent.
    let name = unique_name("pg-form-local");
    let (status, location) = admin
        .post(
            app,
            "/assets/manage/new",
            &[
                ("name", &name),
                ("hostname", "::1"),
                ("port", "5432"),
                ("asset_type", "postgres"),
                ("status", "online"),
                ("ssh_username", "app"),
                ("ssh_password", "role-secret"),
                ("db_route_mode", "ssh_loopback"),
                ("db_gateway_asset_uuid", &gw_uuid),
                ("db_database", ""),
            ],
        )
        .await;
    assert_eq!(status, 303, "{location}");
    let asset = by_name(&mut conn, &name).await.expect("created");
    assert_eq!(asset.db_route_mode.as_deref(), Some("ssh_loopback"));
    assert_eq!(asset.db_tls_server_name, None);
    assert_eq!(asset.hostname, "::1");

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_form_with_an_invalid_route_creates_nothing() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = admin(app, &mut conn).await;
    let gw = gateway(&mut conn, "form-gw").await;
    let gw_uuid = gw.uuid.to_string();
    let name = unique_name("pg-form-bad");

    let replace = |key: &'static str, value: &'static str| {
        let mut fields = direct(&name);
        fields.retain(|(k, _)| *k != key);
        fields.push((key, value));
        fields
    };
    let mut cases: Vec<Vec<(&str, &str)>> = vec![
        replace("db_route_mode", "tcp"),
        replace("db_route_mode", ""),
        replace("db_tls_server_name", ""),
        replace("hostname", "127.0.0.1"),
        replace("ssh_username", ""),
        replace("ssh_password", ""),
        replace("db_tls_ca_pem", "not pem"),
        replace("db_tls_cert_pin", "abcd"),
    ];
    // A direct route that still carries a gateway: the input was not
    // disabled, as a tampered page would send it.
    let mut with_gateway = direct(&name);
    with_gateway.push(("db_gateway_asset_uuid", &gw_uuid));
    cases.push(with_gateway);
    // A loopback route to a name.
    cases.push(vec![
        ("name", &name),
        ("hostname", "localhost"),
        ("port", "5432"),
        ("asset_type", "postgres"),
        ("status", "online"),
        ("ssh_username", "app"),
        ("ssh_password", "role-secret"),
        ("db_route_mode", "ssh_loopback"),
        ("db_gateway_asset_uuid", &gw_uuid),
    ]);
    for fields in cases {
        let (status, location) = admin.post(app, "/assets/manage/new", &fields).await;
        assert_eq!(status, 303);
        assert!(
            location.starts_with("/assets/manage/new"),
            "refused, back to the form: {location} for {fields:?}"
        );
        assert!(by_name(&mut conn, &name).await.is_none(), "{fields:?}");
    }

    // Route fields on an SSH asset are refused, not ignored.
    let ssh_name = unique_name("ssh-form-route");
    let (_, location) = admin
        .post(
            app,
            "/assets/manage/new",
            &[
                ("name", &ssh_name),
                ("hostname", "srv01.contoso.com"),
                ("port", "22"),
                ("asset_type", "ssh"),
                ("status", "online"),
                ("ssh_username", "root"),
                ("ssh_auth_type", "password"),
                ("ssh_password", "p"),
                ("db_route_mode", "direct_tls"),
            ],
        )
        .await;
    assert!(location.starts_with("/assets/manage/new"), "{location}");
    assert!(by_name(&mut conn, &ssh_name).await.is_none());

    test_db::cleanup(&mut conn).await;
}

/// The page offers the SQL types and the route card only while the
/// listener is on, and the form refuses a SQL asset while it is off.
#[tokio::test]
#[serial]
async fn sql_types_are_offered_only_when_the_listener_is_on() {
    let off = TestApp::spawn().await;
    let mut conn = off.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin_off = admin(off, &mut conn).await;
    let page = admin_off.get(off, "/assets/manage/new").await;
    assert!(!page.contains(r#"<option value="postgres""#));
    assert!(!page.contains(r#"<option value="mysql""#));
    let name = unique_name("pg-form-off");
    let (_, location) = admin_off
        .post(off, "/assets/manage/new", &direct(&name))
        .await;
    assert!(location.starts_with("/assets/manage/new"), "{location}");
    assert!(by_name(&mut conn, &name).await.is_none());

    let on = TestApp::spawn_database().await;
    let gw = gateway(&mut conn, "form-gw-listed").await;
    let bare = create_test_ssh_asset(&mut conn, &unique_name("form-gw-bare"))
        .await
        .asset;
    let page = admin_off.get(on, "/assets/manage/new").await;
    assert!(page.contains(r#"<option value="postgres""#));
    assert!(page.contains(r#"<option value="mysql""#));
    assert!(page.contains(r#"data-testid="sql-route-block""#));
    assert!(
        page.contains("mysql: 3306, postgres: 5432"),
        "default ports"
    );
    // Only an SSH asset with an approved host key is offered.
    assert!(page.contains(&format!(r#"<option value="{}""#, gw.uuid)));
    assert!(!page.contains(&format!(r#"<option value="{}""#, bare.uuid)));

    test_db::cleanup(&mut conn).await;
}

/// Saving the edit form unchanged changes nothing, the revision
/// included; changing the route moves it by one.
#[tokio::test]
#[serial]
async fn edit_form_round_trips_the_route_and_moves_the_revision() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = admin(app, &mut conn).await;
    let gw = gateway(&mut conn, "form-gw").await;
    let gw_uuid = gw.uuid.to_string();

    let name = unique_name("pg-form-edit");
    let pin = "ab".repeat(32);
    let mut create = direct(&name);
    create.retain(|(k, _)| !matches!(*k, "db_tls_ca_pem" | "db_tls_cert_pin" | "db_database"));
    create.extend([
        ("db_tls_ca_pem", CA),
        ("db_tls_cert_pin", pin.as_str()),
        ("db_database", "appdb"),
    ]);
    let (status, _) = admin.post(app, "/assets/manage/new", &create).await;
    assert_eq!(status, 303);
    let created = by_name(&mut conn, &name).await.expect("created");
    let edit_path = format!("/assets/manage/{}/edit", created.uuid);

    // The page shows the stored route.
    let page = admin.get(app, &edit_path).await;
    assert!(page.contains(r#"data-testid="sql-route-block""#));
    assert!(page.contains(r#"data-route-mode="direct_tls""#));
    assert!(page.contains(r#"value="db01.contoso.com""#));
    assert!(page.contains(&pin));
    assert!(page.contains("BEGIN CERTIFICATE"));
    assert!(page.contains(r#"data-testid="sql-route-revision">1<"#));

    // Saved as shown, with a blank secret (keep): nothing moves.
    let same: Vec<(&str, &str)> = vec![
        ("name", &name),
        ("hostname", "db01.contoso.com"),
        ("port", "5432"),
        ("status", "online"),
        ("ssh_username", "app"),
        ("ssh_password", ""),
        ("db_route_mode", "direct_tls"),
        ("db_tls_server_name", "db01.contoso.com"),
        ("db_tls_ca_pem", CA),
        ("db_tls_cert_pin", &pin),
        ("db_database", "appdb"),
    ];
    let (status, location) = admin.post(app, &edit_path, &same).await;
    assert!(status == 303 || status == 200, "{status} {location}");
    let after = by_name(&mut conn, &name).await.expect("still there");
    assert_eq!(after.db_route_revision, Some(1));
    assert_eq!(
        after.connection_config["password"],
        created.connection_config["password"]
    );
    assert_eq!(after.connection_config["db_tls_cert_pin"], pin);

    // Through the gateway, the pin removed: one change of route, one
    // step of revision.
    let mut moved: Vec<(&str, &str)> = vec![
        ("name", &name),
        ("hostname", "db01.contoso.com"),
        ("port", "5432"),
        ("status", "online"),
        ("ssh_username", "app"),
        ("ssh_password", ""),
        ("db_route_mode", "ssh_tls"),
        ("db_gateway_asset_uuid", &gw_uuid),
        ("db_tls_server_name", "db01.contoso.com"),
        ("db_tls_ca_pem", CA),
        ("db_tls_cert_pin", ""),
        ("db_database", "appdb"),
    ];
    // The stored secret would go with it: refused until that is confirmed.
    admin.post(app, &edit_path, &moved).await;
    let refused = by_name(&mut conn, &name).await.expect("still there");
    assert_eq!(refused.db_route_mode.as_deref(), Some("direct_tls"));
    assert_eq!(refused.connection_config, after.connection_config);
    moved.push(("confirm_route_change", "on"));
    admin.post(app, &edit_path, &moved).await;
    let after = by_name(&mut conn, &name).await.expect("still there");
    assert_eq!(
        after.connection_config["password"],
        created.connection_config["password"]
    );
    assert_eq!(after.db_route_mode.as_deref(), Some("ssh_tls"));
    assert_eq!(after.ssh_gateway_asset_id, Some(gw.id));
    assert_eq!(after.db_route_revision, Some(2));
    assert!(after.connection_config.get("db_tls_cert_pin").is_none());
    let page = admin.get(app, &edit_path).await;
    assert!(page.contains(&format!(r#"<option value="{gw_uuid}" selected"#)));

    // A refused edit writes nothing.
    let mut bad = moved.clone();
    bad.retain(|(k, _)| *k != "db_route_mode");
    bad.push(("db_route_mode", "tcp"));
    admin.post(app, &edit_path, &bad).await;
    let after = by_name(&mut conn, &name).await.expect("still there");
    assert_eq!(after.db_route_mode.as_deref(), Some("ssh_tls"));
    assert_eq!(after.db_route_revision, Some(2));

    test_db::cleanup(&mut conn).await;
}

/// An SSH asset that SQL assets use as their gateway is not deleted
/// from under them; once they have another route, it is.
#[tokio::test]
#[serial]
async fn attack_gateway_in_use_cannot_be_deleted() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = admin(app, &mut conn).await;
    let gw = gateway(&mut conn, "form-gw").await;
    let gw_uuid = gw.uuid.to_string();

    let name = unique_name("pg-form-behind");
    let mut create = direct(&name);
    create.retain(|(k, _)| *k != "db_route_mode");
    create.extend([
        ("db_route_mode", "ssh_tls"),
        ("db_gateway_asset_uuid", gw_uuid.as_str()),
    ]);
    let (status, _) = admin.post(app, "/assets/manage/new", &create).await;
    assert_eq!(status, 303);
    let behind = by_name(&mut conn, &name).await.expect("created");
    assert_eq!(behind.ssh_gateway_asset_id, Some(gw.id));

    let delete_path = format!("/assets/manage/{gw_uuid}/delete");
    admin.post(app, &delete_path, &[]).await;
    let still: bool = assets::table
        .filter(assets::id.eq(gw.id))
        .select(assets::is_deleted)
        .first(&mut conn)
        .await
        .expect("row");
    assert!(
        !still,
        "the gateway is still in use and must not be deleted"
    );

    // The SQL asset goes direct; the gateway can then be deleted.
    let edit_path = format!("/assets/manage/{}/edit", behind.uuid);
    admin
        .post(
            app,
            &edit_path,
            &[
                ("name", &name),
                ("hostname", "db01.contoso.com"),
                ("port", "5432"),
                ("status", "online"),
                ("ssh_username", "app"),
                ("ssh_password", ""),
                ("db_route_mode", "direct_tls"),
                ("db_tls_server_name", "db01.contoso.com"),
                ("confirm_route_change", "on"),
            ],
        )
        .await;
    let behind = by_name(&mut conn, &name).await.expect("still there");
    assert_eq!(behind.ssh_gateway_asset_id, None);
    admin.post(app, &delete_path, &[]).await;
    let deleted: bool = assets::table
        .filter(assets::id.eq(gw.id))
        .select(assets::is_deleted)
        .first(&mut conn)
        .await
        .expect("row");
    assert!(deleted, "nothing uses it any more");

    test_db::cleanup(&mut conn).await;
}

/// The detail page of a SQL asset says how it is reached and what is
/// trusted on the way, and says so when the gateway stops being
/// usable. It shows that a trust anchor is set, never its value, and
/// nothing of the credential.
#[tokio::test]
#[serial]
async fn detail_page_shows_the_route_and_the_state_of_its_gateway() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = admin(app, &mut conn).await;
    let gw = gateway(&mut conn, "db-detail-gw").await;
    let gw_uuid = gw.uuid.to_string();
    let pin = "ab".repeat(32);

    // A direct route with the public roots.
    let direct_name = unique_name("pg-detail-direct");
    let (status, location) = admin
        .post(app, "/assets/manage/new", &direct(&direct_name))
        .await;
    assert_eq!(status, 303, "{location}");
    let asset = by_name(&mut conn, &direct_name).await.expect("created");
    let html = admin
        .get(app, &format!("/assets/manage/{}", asset.uuid))
        .await;
    assert!(html.contains("data-testid=\"sql-route\""));
    assert!(html.contains("Direct, verified TLS"));
    assert!(html.contains("db01.contoso.com"));
    assert!(html.contains("Public roots of the appliance"));
    assert!(!html.contains("SSH gateway</dt>"));
    assert!(html.contains("Route revision"));
    assert!(html.contains("share its SQL role"));
    assert!(!html.contains("role-secret"));
    assert!(!html.contains("data-testid=\"sql-route-problem\""));

    // Through a gateway, with a CA bundle and a pin.
    let name = unique_name("my-detail-gw");
    let (status, location) = admin
        .post(
            app,
            "/assets/manage/new",
            &[
                ("name", &name),
                ("hostname", "10.0.0.5"),
                ("port", "3306"),
                ("asset_type", "mysql"),
                ("status", "online"),
                ("ssh_username", "app"),
                ("ssh_password", "role-secret"),
                ("db_route_mode", "ssh_tls"),
                ("db_gateway_asset_uuid", &gw_uuid),
                ("db_tls_server_name", "db.contoso.com"),
                ("db_tls_ca_pem", CA),
                ("db_tls_cert_pin", &pin),
                ("db_database", "appdb"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{location}");
    let asset = by_name(&mut conn, &name).await.expect("created");
    let page = format!("/assets/manage/{}", asset.uuid);
    let html = admin.get(app, &page).await;
    assert!(html.contains("Through an SSH gateway, verified TLS"));
    assert!(html.contains(&format!("href=\"/assets/manage/{gw_uuid}\"")));
    assert!(html.contains(&gw.name));
    assert!(html.contains("host key approved"));
    assert!(html.contains("CA bundle of this asset, and a pinned certificate"));
    assert!(html.contains("appdb"));
    // That an anchor is set, never what it is.
    assert!(!html.contains(&pin));
    assert!(!html.contains("BEGIN CERTIFICATE"));
    assert!(!html.contains("role-secret"));
    assert!(!html.contains("data-testid=\"sql-gateway-problem\""));

    // The gateway's key no longer matches: the page says so.
    diesel::update(assets::table.filter(assets::id.eq(gw.id)))
        .set(assets::connection_config.eq(json!({
            "ssh_host_key": HOST_KEY,
            "ssh_host_key_mismatch": true,
        })))
        .execute(&mut conn)
        .await
        .expect("flag");
    let html = admin.get(app, &page).await;
    assert!(html.contains("data-testid=\"sql-gateway-problem\""));
    assert!(html.contains("no longer matches the approved one"));
    assert!(!html.contains("host key approved"));

    // An SSH asset has no such card.
    let html = admin.get(app, &format!("/assets/manage/{gw_uuid}")).await;
    assert!(!html.contains("data-testid=\"sql-route\""));

    test_db::cleanup(&mut conn).await;
}
