/// VAUBAN Web - SQL assets over the API.
///
/// Creation and update of `mysql` and `postgres` assets by their three
/// routes, with the SQL listener on (`TestApp::spawn_database`), and
/// the refusals: unknown route, gateway that cannot be one, anchors
/// that are not what they claim, listener off.
use axum::http::header;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::{Value, json};
use serial_test::serial;

use crate::common::{TestApp, test_db};
use crate::fixtures::{
    create_admin_user, create_test_rdp_asset, create_test_ssh_asset, unique_name,
};

const CA: &str = include_str!("../../../shared/tests/fixtures/db_test_ca.pem");
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGatewayKeyForTestsOnly00000000000000000000";

struct Api<'a> {
    app: &'a TestApp,
    key: String,
}

impl Api<'_> {
    async fn create(&self, body: Value) -> (u16, Value) {
        let response = self
            .app
            .server
            .post("/api/v1/assets/manage")
            .add_header(header::AUTHORIZATION, self.app.api_key_header(&self.key))
            .json(&body)
            .await;
        let status = response.status_code().as_u16();
        (
            status,
            serde_json::from_str(&response.text()).unwrap_or(Value::Null),
        )
    }

    async fn update(&self, uuid: &str, body: Value) -> (u16, Value) {
        let response = self
            .app
            .server
            .put(&format!("/api/v1/assets/manage/{uuid}"))
            .add_header(header::AUTHORIZATION, self.app.api_key_header(&self.key))
            .json(&body)
            .await;
        let status = response.status_code().as_u16();
        (
            status,
            serde_json::from_str(&response.text()).unwrap_or(Value::Null),
        )
    }
}

async fn api<'a>(app: &'a TestApp, conn: &mut diesel_async::AsyncPgConnection) -> Api<'a> {
    let admin = create_admin_user(conn, &app.auth_service, &unique_name("db_admin")).await;
    Api {
        app,
        key: admin.api_key,
    }
}

/// An SSH asset with an approved host key: what a gateway must be.
async fn gateway(conn: &mut diesel_async::AsyncPgConnection, tag: &str) -> (i32, String) {
    use vauban_web::schema::assets;
    let asset = create_test_ssh_asset(conn, &unique_name(tag)).await.asset;
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(json!({ "ssh_host_key": HOST_KEY })))
        .execute(conn)
        .await
        .expect("pin the host key");
    (asset.id, asset.uuid.to_string())
}

fn postgres(name: &str) -> Value {
    json!({
        "name": name,
        "hostname": "db01.contoso.com",
        "asset_type": "postgres",
        "db_route_mode": "direct_tls",
        "db_tls_server_name": "db01.contoso.com",
        "db_role": "app",
    })
}

fn with(mut base: Value, extra: Value) -> Value {
    if let (Some(base), Some(extra)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in extra {
            if v.is_null() {
                base.remove(k);
            } else {
                base.insert(k.clone(), v.clone());
            }
        }
    }
    base
}

fn error_text(body: &Value) -> String {
    body.to_string()
}

#[tokio::test]
#[serial]
async fn sql_assets_are_created_by_each_of_the_three_routes() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let api = api(app, &mut conn).await;
    let (gateway_id, gateway_uuid) = gateway(&mut conn, "db-gw").await;

    // direct_tls, PostgreSQL: default port, revision 1, role stored.
    let (status, body) = api.create(postgres(&unique_name("pg-direct"))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["asset_type"], "postgres");
    assert_eq!(body["port"], 5432);
    assert_eq!(body["db_route_mode"], "direct_tls");
    assert_eq!(body["db_tls_server_name"], "db01.contoso.com");
    assert_eq!(body["db_route_revision"], 1);
    assert_eq!(body["ssh_gateway_asset_id"], Value::Null);
    assert_eq!(body["db_gateway_asset_uuid"], Value::Null);
    assert_eq!(body["connection_username"], "app");

    // ssh_tls, MySQL: through the gateway, anchors and database kept.
    let (status, body) = api
        .create(with(
            postgres(&unique_name("my-tunnel")),
            json!({
                "asset_type": "mysql",
                "hostname": "10.0.0.5",
                "db_route_mode": "ssh_tls",
                "db_gateway_asset_uuid": gateway_uuid,
                "db_tls_server_name": "db.contoso.com",
                "db_tls_ca_pem": CA,
                "db_tls_cert_pin": "ab".repeat(32),
                "db_database": "appdb",
            }),
        ))
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["port"], 3306);
    assert_eq!(body["ssh_gateway_asset_id"], gateway_id);
    // The answer names the gateway the way a request does.
    assert_eq!(body["db_gateway_asset_uuid"], gateway_uuid);
    assert_eq!(body["db_tls_server_name"], "db.contoso.com");
    assert_eq!(body["connection_config"]["db_tls_ca_pem"], CA.trim());
    assert_eq!(
        body["connection_config"]["db_tls_cert_pin"],
        "ab".repeat(32)
    );
    assert_eq!(body["connection_config"]["db_database"], "appdb");

    // ssh_loopback: the literal, no TLS material.
    let (status, body) = api
        .create(with(
            postgres(&unique_name("pg-local")),
            json!({
                "hostname": "127.0.0.1",
                "db_route_mode": "ssh_loopback",
                "db_gateway_asset_uuid": gateway_uuid,
                "db_tls_server_name": null,
            }),
        ))
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["db_route_mode"], "ssh_loopback");
    assert_eq!(body["db_tls_server_name"], Value::Null);
    assert_eq!(body["ssh_gateway_asset_id"], gateway_id);
    // The answer names the gateway the way a request does.
    assert_eq!(body["db_gateway_asset_uuid"], gateway_uuid);

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_sql_asset_with_an_invalid_route_is_rejected() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let api = api(app, &mut conn).await;
    let (_gateway_id, gateway_uuid) = gateway(&mut conn, "db-gw").await;
    let name = || unique_name("pg-bad");

    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "no mode",
            json!({"db_route_mode": null}),
            "route mode is required",
        ),
        (
            "plain TCP",
            json!({"db_route_mode": "tcp"}),
            "unknown route mode",
        ),
        (
            "direct with a gateway",
            json!({"db_gateway_asset_uuid": gateway_uuid}),
            "no SSH gateway",
        ),
        (
            "direct without a name",
            json!({"db_tls_server_name": null}),
            "certificate must carry",
        ),
        (
            "a name that is not one",
            json!({"db_tls_server_name": "db01:5432"}),
            "host name or an IP",
        ),
        (
            "the bastion itself",
            json!({"hostname": "127.0.0.1"}),
            "bastion itself",
        ),
        ("no role", json!({"db_role": null}), "SQL role is required"),
        (
            "a CA that is not PEM",
            json!({"db_tls_ca_pem": "not pem"}),
            "not PEM",
        ),
        (
            "a pin that is not a hash",
            json!({"db_tls_cert_pin": "SHA256:abcd"}),
            "64 lowercase",
        ),
        (
            "tunnel without a gateway",
            json!({"db_route_mode": "ssh_tls"}),
            "needs an SSH gateway",
        ),
        (
            "loopback to a name",
            json!({"db_route_mode": "ssh_loopback", "db_gateway_asset_uuid": gateway_uuid,
                   "db_tls_server_name": null, "hostname": "localhost"}),
            "127.0.0.1 or ::1",
        ),
        (
            "loopback with a CA",
            json!({"db_route_mode": "ssh_loopback", "db_gateway_asset_uuid": gateway_uuid,
                   "db_tls_server_name": null, "hostname": "127.0.0.1", "db_tls_ca_pem": CA}),
            "no SQL TLS",
        ),
    ];
    for (what, change, needle) in cases {
        let (status, body) = api.create(with(postgres(&name()), change)).await;
        assert_eq!(status, 400, "{what}: {body}");
        assert!(
            error_text(&body).contains(needle),
            "{what}: expected {needle:?} in {body}"
        );
    }
    // Nothing was written by any of them.
    let left: i64 = vauban_web::schema::assets::table
        .filter(vauban_web::schema::assets::asset_type.eq("postgres"))
        .count()
        .get_result(&mut conn)
        .await
        .expect("count");
    assert_eq!(left, 0);

    test_db::cleanup(&mut conn).await;
}

/// A gateway is an SSH asset, not deleted, with an approved host key
/// that still matches. Anything else is refused by name.
#[tokio::test]
#[serial]
async fn attack_gateway_that_cannot_be_one_is_rejected() {
    use vauban_web::schema::assets;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let api = api(app, &mut conn).await;
    let tunnel = |gateway_uuid: &str| {
        with(
            postgres(&unique_name("pg-gw")),
            json!({"db_route_mode": "ssh_tls", "db_gateway_asset_uuid": gateway_uuid}),
        )
    };

    // Not a UUID, and a UUID of nothing.
    let (status, body) = api.create(tunnel("gw01")).await;
    assert_eq!(status, 400);
    assert!(error_text(&body).contains("UUID of an asset"), "{body}");
    let (status, body) = api.create(tunnel(&uuid::Uuid::new_v4().to_string())).await;
    assert_eq!(status, 400);
    assert!(error_text(&body).contains("does not exist"), "{body}");

    // An RDP asset.
    let rdp = create_test_rdp_asset(&mut conn, &unique_name("db-rdp"))
        .await
        .asset;
    let (status, body) = api.create(tunnel(&rdp.uuid.to_string())).await;
    assert_eq!(status, 400);
    assert!(error_text(&body).contains("must be an SSH asset"), "{body}");

    // An SSH asset without an approved host key.
    let bare = create_test_ssh_asset(&mut conn, &unique_name("db-bare"))
        .await
        .asset;
    let (status, body) = api.create(tunnel(&bare.uuid.to_string())).await;
    assert_eq!(status, 400);
    assert!(error_text(&body).contains("no approved host key"), "{body}");

    // A host key that no longer matches.
    let (mismatch_id, mismatch_uuid) = gateway(&mut conn, "db-mismatch").await;
    diesel::update(assets::table.filter(assets::id.eq(mismatch_id)))
        .set(assets::connection_config.eq(json!({
            "ssh_host_key": HOST_KEY,
            "ssh_host_key_mismatch": true,
        })))
        .execute(&mut conn)
        .await
        .expect("flag the mismatch");
    let (status, body) = api.create(tunnel(&mismatch_uuid)).await;
    assert_eq!(status, 400);
    assert!(error_text(&body).contains("no longer matches"), "{body}");

    // A soft-deleted gateway answers like one that does not exist.
    let (deleted_id, deleted_uuid) = gateway(&mut conn, "db-deleted").await;
    diesel::update(assets::table.filter(assets::id.eq(deleted_id)))
        .set((
            assets::is_deleted.eq(true),
            assets::connection_config.eq(json!({})),
        ))
        .execute(&mut conn)
        .await
        .expect("soft delete");
    let (status, body) = api.create(tunnel(&deleted_uuid)).await;
    assert_eq!(status, 400);
    assert!(error_text(&body).contains("does not exist"), "{body}");

    // A SQL asset cannot be a gateway either.
    let (status, body) = api.create(postgres(&unique_name("pg-as-gw"))).await;
    assert_eq!(status, 200, "{body}");
    let sql_uuid = body["uuid"].as_str().expect("uuid").to_string();
    let (status, body) = api.create(tunnel(&sql_uuid)).await;
    assert_eq!(status, 400);
    assert!(error_text(&body).contains("must be an SSH asset"), "{body}");

    test_db::cleanup(&mut conn).await;
}

/// With the listener off, as shipped, no SQL asset is created; and
/// route fields on an asset of another type are refused, not ignored.
#[tokio::test]
#[serial]
async fn sql_assets_need_the_listener_and_routes_need_a_sql_asset() {
    let off = TestApp::spawn().await;
    let mut conn = off.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let api_off = api(off, &mut conn).await;
    let (status, body) = api_off.create(postgres(&unique_name("pg-off"))).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        error_text(&body).contains("ssh.database.enabled = false"),
        "{body}"
    );

    for app in [off, TestApp::spawn_database().await] {
        let api = Api {
            app,
            key: api_off.key.clone(),
        };
        for extra in [
            json!({"db_route_mode": "direct_tls"}),
            json!({"db_role": "app"}),
            json!({"db_tls_ca_pem": CA}),
        ] {
            let body = with(
                json!({"name": unique_name("ssh-with-route"), "hostname": "srv01.contoso.com",
                       "asset_type": "ssh"}),
                extra,
            );
            let (status, answer) = api.create(body).await;
            assert_eq!(status, 400, "{answer}");
            assert!(
                error_text(&answer).contains("only valid on a MySQL or PostgreSQL"),
                "{answer}"
            );
        }
    }

    test_db::cleanup(&mut conn).await;
}

/// The revision moves when anything a connection is routed by or
/// trusts changes, and stays when nothing of the sort does.
#[tokio::test]
#[serial]
async fn route_revision_moves_with_routing_and_trust_only() {
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let api = api(app, &mut conn).await;
    let (gateway_id, gateway_uuid) = gateway(&mut conn, "db-gw").await;

    let (status, body) = api.create(postgres(&unique_name("pg-rev"))).await;
    assert_eq!(status, 200, "{body}");
    let uuid = body["uuid"].as_str().expect("uuid").to_string();
    let revision = |body: &Value| body["db_route_revision"].as_i64().expect("revision");
    assert_eq!(revision(&body), 1);

    // Not routing: the description, the initial database.
    let (status, body) = api.update(&uuid, json!({"description": "reporting"})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(revision(&body), 1);
    let (_, body) = api.update(&uuid, json!({"db_database": "appdb"})).await;
    assert_eq!(revision(&body), 1);
    assert_eq!(body["connection_config"]["db_database"], "appdb");

    // Routing or trust: each one moves it by one, and what the request
    // does not mention is kept.
    let (_, body) = api.update(&uuid, json!({"port": 5433})).await;
    assert_eq!(revision(&body), 2);
    let (_, body) = api
        .update(&uuid, json!({"hostname": "db02.contoso.com"}))
        .await;
    assert_eq!(revision(&body), 3);
    assert_eq!(body["db_tls_server_name"], "db01.contoso.com", "kept");
    let (_, body) = api
        .update(&uuid, json!({"db_tls_server_name": "db02.contoso.com"}))
        .await;
    assert_eq!(revision(&body), 4);
    let (_, body) = api.update(&uuid, json!({"db_role": "reporting"})).await;
    assert_eq!(revision(&body), 5);
    assert_eq!(body["connection_username"], "reporting");
    let (_, body) = api
        .update(&uuid, json!({"db_tls_cert_pin": "cd".repeat(32)}))
        .await;
    assert_eq!(revision(&body), 6);
    let (_, body) = api.update(&uuid, json!({"db_tls_ca_pem": CA})).await;
    assert_eq!(revision(&body), 7);
    assert_eq!(body["connection_config"]["db_database"], "appdb", "kept");

    // An empty string clears an optional anchor.
    let (_, body) = api.update(&uuid, json!({"db_tls_cert_pin": ""})).await;
    assert_eq!(revision(&body), 8);
    assert_eq!(body["connection_config"].get("db_tls_cert_pin"), None);

    // Through a gateway, then direct again without blanking the field.
    let (status, body) = api
        .update(
            &uuid,
            json!({"db_route_mode": "ssh_tls", "db_gateway_asset_uuid": gateway_uuid}),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(revision(&body), 9);
    assert_eq!(body["ssh_gateway_asset_id"], gateway_id);
    // The answer names the gateway the way a request does.
    assert_eq!(body["db_gateway_asset_uuid"], gateway_uuid);
    let (status, body) = api
        .update(&uuid, json!({"db_route_mode": "direct_tls"}))
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(revision(&body), 10);
    assert_eq!(body["ssh_gateway_asset_id"], Value::Null);
    assert_eq!(body["db_gateway_asset_uuid"], Value::Null);

    // A refused update writes nothing and moves nothing.
    let (status, _) = api.update(&uuid, json!({"db_route_mode": "tcp"})).await;
    assert_eq!(status, 400);
    let (status, _) = api.update(&uuid, json!({"db_tls_server_name": ""})).await;
    assert_eq!(status, 400, "a TLS route cannot lose its name");
    let stored: Option<i32> = vauban_web::schema::assets::table
        .filter(vauban_web::schema::assets::uuid.eq(uuid::Uuid::parse_str(&uuid).expect("uuid")))
        .select(vauban_web::schema::assets::db_route_revision)
        .first(&mut conn)
        .await
        .expect("row");
    assert_eq!(stored, Some(10));

    test_db::cleanup(&mut conn).await;
}

/// When the gateway moves, every SQL asset behind it is re-versioned:
/// a mandate issued for the earlier address opens nothing.
#[tokio::test]
#[serial]
async fn moving_a_gateway_moves_the_revision_of_what_is_behind_it() {
    use vauban_web::schema::assets;
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let api = api(app, &mut conn).await;
    let (_gateway_id, gateway_uuid) = gateway(&mut conn, "db-gw").await;
    let (_other_id, other_uuid) = gateway(&mut conn, "db-gw-other").await;

    let behind = |name: String, gw: &str| {
        with(
            postgres(&name),
            json!({"db_route_mode": "ssh_tls", "db_gateway_asset_uuid": gw}),
        )
    };
    let (_, a) = api.create(behind(unique_name("pg-a"), &gateway_uuid)).await;
    let (_, b) = api.create(behind(unique_name("pg-b"), &gateway_uuid)).await;
    let (_, c) = api.create(behind(unique_name("pg-c"), &other_uuid)).await;
    let (_, d) = api.create(postgres(&unique_name("pg-d"))).await;
    let revision_of = |body: &Value| body["uuid"].as_str().expect("uuid").to_string();
    let uuids = [
        revision_of(&a),
        revision_of(&b),
        revision_of(&c),
        revision_of(&d),
    ];

    // Renaming the gateway is not moving it.
    let (status, body) = api
        .update(&gateway_uuid, json!({"description": "edge"}))
        .await;
    assert_eq!(status, 200, "{body}");
    // Its port changes: a and b move, c and d do not.
    let (status, body) = api.update(&gateway_uuid, json!({"port": 2022})).await;
    assert_eq!(status, 200, "{body}");

    let mut revisions = Vec::new();
    for uuid in &uuids {
        let r: Option<i32> = assets::table
            .filter(assets::uuid.eq(uuid::Uuid::parse_str(uuid).expect("uuid")))
            .select(assets::db_route_revision)
            .first(&mut conn)
            .await
            .expect("row");
        revisions.push(r);
    }
    assert_eq!(revisions, vec![Some(2), Some(2), Some(1), Some(1)]);

    test_db::cleanup(&mut conn).await;
}

/// The host key of a gateway is what a SQL connection through it
/// trusts. Pinning another key moves the revision of the SQL assets
/// behind that gateway, in the same transaction as the pin; pinning
/// the same key again, or a pin refused because it changed meanwhile,
/// moves nothing.
#[tokio::test]
#[serial]
async fn a_new_gateway_host_key_moves_the_revision_of_what_is_behind_it() {
    use vauban_web::models::asset::ConfigPatch;
    use vauban_web::schema::assets;
    use vauban_web::services::db_route::pin_host_key;

    const NEW_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnotherKeyForTheGatewayTests";
    let app = TestApp::spawn_database().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let api = api(app, &mut conn).await;
    let (gateway_id, gateway_uuid) = gateway(&mut conn, "db-gwk").await;
    let (_other_id, other_uuid) = gateway(&mut conn, "db-gwk-other").await;
    let behind = |name: String, gw: &str| {
        with(
            postgres(&name),
            json!({"db_route_mode": "ssh_tls", "db_gateway_asset_uuid": gw}),
        )
    };
    let (_, a) = api
        .create(behind(unique_name("pgk-a"), &gateway_uuid))
        .await;
    let (_, b) = api.create(behind(unique_name("pgk-b"), &other_uuid)).await;
    let (_, c) = api.create(postgres(&unique_name("pgk-c"))).await;
    let uuids: Vec<uuid::Uuid> = [&a, &b, &c]
        .iter()
        .map(|body| uuid::Uuid::parse_str(body["uuid"].as_str().expect("uuid")).expect("uuid"))
        .collect();
    let gateway_uuid = uuid::Uuid::parse_str(&gateway_uuid).expect("uuid");
    let pin = |key: &'static str, expecting: &'static str| {
        ConfigPatch::new()
            .set("ssh_host_key", key.to_string())
            .remove("ssh_host_key_mismatch")
            .expecting("ssh_host_key", Some(expecting))
    };

    let mut seen = Vec::new();
    for (label, patch, key_changes, pinned) in [
        // The same key again: stored, nothing moves.
        ("same key", pin(HOST_KEY, HOST_KEY), false, 1),
        // A pin made on a key that is no longer the stored one:
        // refused, and nothing moves even though the key would change.
        (
            "stale decision",
            pin(NEW_KEY, "ssh-ed25519 AAAAstale"),
            true,
            0,
        ),
        // The administrator accepts another key: what is behind moves.
        ("new key", pin(NEW_KEY, HOST_KEY), true, 1),
    ] {
        let done = pin_host_key(&mut conn, gateway_uuid, gateway_id, &patch, key_changes)
            .await
            .expect("pin");
        assert_eq!(done, pinned, "{label}");
        let mut revisions = Vec::new();
        for uuid in &uuids {
            let r: Option<i32> = assets::table
                .filter(assets::uuid.eq(uuid))
                .select(assets::db_route_revision)
                .first(&mut conn)
                .await
                .expect("row");
            revisions.push(r);
        }
        seen.push((label, revisions));
    }
    assert_eq!(
        seen,
        vec![
            ("same key", vec![Some(1), Some(1), Some(1)]),
            ("stale decision", vec![Some(1), Some(1), Some(1)]),
            // Behind this gateway only; the other gateway's asset and
            // the direct one keep their revision.
            ("new key", vec![Some(2), Some(1), Some(1)]),
        ]
    );
    let stored: serde_json::Value = assets::table
        .filter(assets::id.eq(gateway_id))
        .select(assets::connection_config)
        .first(&mut conn)
        .await
        .expect("gateway");
    assert_eq!(stored["ssh_host_key"], NEW_KEY);

    test_db::cleanup(&mut conn).await;
}

/// Both places that store a fetched host key go through the function
/// that re-versions the SQL assets behind a gateway: neither writes
/// the pin on its own.
#[test]
fn both_host_key_approvals_reversion_the_dependents() {
    // The API adds the lock of a provisioning key around the same
    // function.
    assert!(
        include_str!("../../src/services/provision_scope.rs")
            .contains("crate::services::db_route::pin_host_key("),
        "store_pin writes through pin_host_key"
    );
    for (name, source, through) in [
        (
            "web",
            include_str!("../../src/handlers/web/ssh.rs"),
            "crate::services::db_route::pin_host_key(",
        ),
        (
            "api",
            include_str!("../../src/handlers/api/manage_assets.rs"),
            "provision_scope::store_pin(",
        ),
    ] {
        let pins: Vec<&str> = source
            .split(".set(\"ssh_host_key\", host_key.clone())")
            .skip(1)
            .collect();
        assert_eq!(pins.len(), 1, "{name}: one place stores a fetched key");
        let after = &pins[0][..pins[0].len().min(1200)];
        assert!(
            after.contains(through),
            "{name}: the pin goes through pin_host_key"
        );
        assert!(
            !after.contains("patch_connection_config("),
            "{name}: the pin is not written on its own"
        );
        assert!(after.contains("key_changes"), "{name}");
    }
}
