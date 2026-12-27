//! What a provisioning key reaches: the assets it created, until they
//! join a group.

use axum::http::Method;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;

use crate::common::provisioning_mocks::{self as mocks, AssetApi};
use crate::common::{TestApp, test_db};
use crate::fixtures::{
    asset_group_id_by_uuid, create_staff_only_user, create_test_asset_group, create_test_ssh_asset,
    unique_name,
};
use vauban_web::models::api_key::ApiKeyScope;

/// What a provisioning key must send to pin an identity.
const EXPECTING: &str = "expected_new_fingerprint=SHA256:expected";

pub struct Scene {
    pub app: &'static TestApp,
    pub conn: vauban_web::db::DbConnection,
    /// A provisioning key, another one of the same owner, an admin key.
    pub key: AssetApi,
    pub other: AssetApi,
    pub admin: AssetApi,
}

pub async fn scene() -> Scene {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &unique_name("prov")).await;
    let key = AssetApi::with_key(app, &mut conn, &staff, ApiKeyScope::Provision).await;
    let other = AssetApi::with_key(app, &mut conn, &staff, ApiKeyScope::Provision).await;
    let admin = AssetApi::with_key(app, &mut conn, &staff, ApiKeyScope::Admin).await;
    Scene {
        app,
        conn,
        key,
        other,
        admin,
    }
}

pub fn ssh(tag: &str) -> Value {
    let name = unique_name(tag);
    json!({ "name": name, "hostname": format!("{name}.contoso.com"), "asset_type": "ssh" })
}

pub async fn asset_id(conn: &mut AsyncPgConnection, uuid: &str) -> i32 {
    use vauban_web::schema::assets;
    assets::table
        .filter(assets::uuid.eq(Uuid::parse_str(uuid).expect("uuid")))
        .select(assets::id)
        .first(conn)
        .await
        .expect("asset id")
}

pub async fn join_group(conn: &mut AsyncPgConnection, asset: &str) -> i32 {
    use vauban_web::schema::asset_asset_groups as aag;
    let group = create_test_asset_group(conn, &unique_name("prov-group")).await;
    let group = asset_group_id_by_uuid(conn, &group).await;
    let asset = asset_id(conn, asset).await;
    diesel::insert_into(aag::table)
        .values((aag::asset_id.eq(asset), aag::asset_group_id.eq(group)))
        .execute(conn)
        .await
        .expect("join the group");
    group
}

/// Pin what the host of `asset` presents, with the key that may.
pub async fn pin(conn: &mut AsyncPgConnection, asset: &str) {
    use vauban_web::schema::assets;
    let (key, fingerprint) = mocks::identity(asset);
    diesel::update(assets::table.filter(assets::id.eq(asset_id(conn, asset).await)))
        .set(assets::connection_config.eq(json!({
            "ssh_host_key": key,
            "ssh_host_key_fingerprint": fingerprint,
        })))
        .execute(conn)
        .await
        .expect("pin the host key");
}

#[tokio::test]
#[serial]
async fn a_key_creates_reads_and_updates_its_asset() {
    let mut s = scene().await;
    let id = s.key.created(ssh("own")).await;

    let (status, body) = s.key.get(&format!("/{id}")).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        !body.to_string().contains(&s.key.key_uuid.to_string()),
        "the provenance is not shown"
    );
    let (status, body) = s.key.put(&id, json!({ "description": "by the key" })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["description"], "by the key");
    let (status, body) = s.key.get(&format!("/{id}/ssh-host-key")).await;
    assert_eq!((status, &body["status"]), (200, &json!("no_key")));

    use vauban_web::schema::assets;
    let stored: Option<Uuid> = assets::table
        .filter(assets::uuid.eq(Uuid::parse_str(&id).expect("uuid")))
        .select(assets::created_by_api_key_uuid)
        .first(&mut s.conn)
        .await
        .expect("provenance");
    assert_eq!(stored, Some(s.key.key_uuid));

    let events = mocks::audit_events(
        shared::messages::AuditEventType::AssetCreated,
        &s.key.owner,
        1,
    )
    .await;
    assert_eq!(events[0]["api_key_id"], json!(s.key.key_uuid.to_string()));
}

/// Every route of the key, on assets that are not its own: created by
/// another key of the same user, by an admin key, from the web pages.
/// The answer is the one an unknown UUID gets, and no target is asked
/// anything.
#[tokio::test]
#[serial]
async fn attack_provision_key_on_an_asset_that_is_not_its_own_is_rejected() {
    let mut s = scene().await;
    let web = create_test_ssh_asset(&mut s.conn, "prov-web").await.asset;
    let by_admin = ssh("by-admin");
    let host = by_admin["hostname"].as_str().expect("host").to_string();
    mocks::present(&host, "foreign");
    let foreign = [
        s.other.created(ssh("by-other")).await,
        s.admin.created(by_admin).await,
        web.uuid.to_string(),
        "00000000-0000-4000-8000-00000000dead".to_string(),
    ];
    let mut answers = Vec::new();
    for id in &foreign {
        for (method, path, body) in [
            (Method::GET, format!("/{id}"), None),
            (
                Method::PUT,
                format!("/{id}"),
                Some(json!({ "description": "x" })),
            ),
            (Method::GET, format!("/{id}/ssh-host-key"), None),
            (
                Method::POST,
                format!("/{id}/ssh-host-key?{EXPECTING}"),
                None,
            ),
            (Method::GET, format!("/{id}/rdp-server-cert"), None),
            (
                Method::POST,
                format!("/{id}/rdp-server-cert?{EXPECTING}"),
                None,
            ),
        ] {
            let (status, body) = s.key.call(method.clone(), &path, body).await;
            assert_eq!(status, 404, "{method} {path}: {body}");
            answers.push(body);
        }
    }
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    assert_eq!(mocks::proxy_contacts(&host), 0);

    // An admin key keeps them all.
    for id in &foreign[..3] {
        assert_eq!(s.admin.get(&format!("/{id}")).await.0, 200);
    }
}

#[tokio::test]
#[serial]
async fn attack_groups_sent_by_a_provision_key_are_rejected() {
    let s = scene().await;
    let id = s.key.created(ssh("groups")).await;
    for extra in [json!({ "group_id": 1 }), json!({ "group_ids": [1] })] {
        let mut body = ssh("grouped");
        for (k, v) in extra.as_object().expect("object") {
            body[k] = v.clone();
        }
        let (status, answer) = s.key.create(body).await;
        assert_eq!(status, 400, "{answer}");
        assert!(answer.to_string().contains("group"), "{answer}");
        let (status, answer) = s.key.put(&id, extra.clone()).await;
        assert_eq!(status, 400, "{answer}");
        // Other keys see it ignored, as before.
        assert_eq!(s.admin.put(&id, extra).await.0, 200);
    }
}

#[tokio::test]
#[serial]
async fn an_asset_in_a_group_is_read_only_until_it_leaves() {
    let mut s = scene().await;
    let id = s.key.created(ssh("frozen")).await;
    let group = join_group(&mut s.conn, &id).await;

    for path in [format!("/{id}"), format!("/{id}/ssh-host-key")] {
        assert_eq!(s.key.get(&path).await.0, 200, "{path}");
    }
    let (status, body) = s.key.put(&id, json!({ "description": "late" })).await;
    assert_eq!(status, 409, "{body}");
    let (status, body) = s.key.post(&format!("/{id}/ssh-host-key?{EXPECTING}")).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(s.admin.put(&id, json!({ "description": "x" })).await.0, 200);

    use vauban_web::schema::asset_asset_groups as aag;
    diesel::delete(aag::table.filter(aag::asset_group_id.eq(group)))
        .execute(&mut s.conn)
        .await
        .expect("leave the group");
    let (status, body) = s.key.put(&id, json!({ "description": "back" })).await;
    assert_eq!(status, 200, "{body}");
}

fn postgres_through(gateway: &str) -> Value {
    json!({
        "name": unique_name("pg"),
        "hostname": "127.0.0.1",
        "asset_type": "postgres",
        "db_route_mode": "ssh_loopback",
        "db_gateway_asset_uuid": gateway,
        "db_role": "app",
    })
}

/// A gateway that SQL assets go through is not moved by the key; it is
/// by an administrator. A gateway in a group can still be named.
#[tokio::test]
#[serial]
async fn attack_moving_a_gateway_with_dependents_is_rejected() {
    let mut s = scene().await;
    let gateway = s.key.created(ssh("gw")).await;
    pin(&mut s.conn, &gateway).await;
    join_group(&mut s.conn, &gateway).await;
    let sql = s.key.created(postgres_through(&gateway)).await;
    use vauban_web::schema::asset_asset_groups as aag;
    diesel::delete(aag::table)
        .execute(&mut s.conn)
        .await
        .expect("thaw");

    for change in [
        json!({ "hostname": "evil.contoso.com" }),
        json!({ "port": 2222 }),
    ] {
        let (status, body) = s.key.put(&gateway, change).await;
        assert_eq!(status, 409, "{body}");
    }
    // What does not redirect anything is free.
    assert_eq!(
        s.key.put(&gateway, json!({ "description": "x" })).await.0,
        200
    );
    assert_eq!(s.admin.put(&gateway, json!({ "port": 2222 })).await.0, 200);
    let (_, body) = s.key.get(&format!("/{sql}")).await;
    assert_eq!(body["db_route_revision"], 2, "re-versioned for the admin");
}

#[tokio::test]
#[serial]
async fn attack_gateway_of_someone_else_is_rejected() {
    let mut s = scene().await;
    let foreign = s.admin.created(ssh("foreign-gw")).await;
    pin(&mut s.conn, &foreign).await;
    let (status, body) = s.key.create(postgres_through(&foreign)).await;
    assert_eq!(status, 404, "{body}");

    let own = s.key.created(ssh("own-gw")).await;
    pin(&mut s.conn, &own).await;
    let sql = s.key.created(postgres_through(&own)).await;
    let (status, body) = s
        .key
        .put(&sql, json!({ "db_gateway_asset_uuid": foreign }))
        .await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(s.admin.create(postgres_through(&foreign)).await.0, 200);
}

/// The cleanup deletes a revoked key; what it created keeps its mark,
/// and no other key inherits it.
#[tokio::test]
#[serial]
async fn revoking_the_key_leaves_the_asset_and_its_provenance() {
    use vauban_web::schema::{api_keys, assets};
    let mut s = scene().await;
    let id = s.key.created(ssh("orphan")).await;
    diesel::delete(api_keys::table.filter(api_keys::uuid.eq(s.key.key_uuid)))
        .execute(&mut s.conn)
        .await
        .expect("the key can be deleted");
    let stored: Option<Uuid> = assets::table
        .filter(assets::uuid.eq(Uuid::parse_str(&id).expect("uuid")))
        .select(assets::created_by_api_key_uuid)
        .first(&mut s.conn)
        .await
        .expect("provenance");
    assert_eq!(stored, Some(s.key.key_uuid));
    assert_eq!(s.key.get(&format!("/{id}")).await.0, 401);
    assert_eq!(s.other.get(&format!("/{id}")).await.0, 404);
    assert_eq!(s.admin.get(&format!("/{id}")).await.0, 200);
}

/// A group that does not exist leaves no asset behind.
#[tokio::test]
#[serial]
async fn an_unknown_group_creates_nothing() {
    use vauban_web::schema::assets;
    let mut s = scene().await;
    let mut body = ssh("half");
    let name = body["name"].as_str().expect("name").to_string();
    body["group_ids"] = json!([2_000_000_000]);
    let (status, _) = s.admin.create(body).await;
    assert!(status >= 400);
    let left: i64 = assets::table
        .filter(assets::name.eq(name))
        .count()
        .get_result(&mut s.conn)
        .await
        .expect("count");
    assert_eq!(left, 0);
}

/// The provenance comes from the authentication: a request that names a
/// key changes nothing.
#[tokio::test]
#[serial]
async fn forged_provenance_in_a_request_is_ignored() {
    let s = scene().await;
    let mut body = ssh("forged");
    body["created_by_api_key_uuid"] = json!(s.other.key_uuid);
    let id = s.key.created(body).await;
    let claim = json!({ "created_by_api_key_uuid": s.other.key_uuid });
    assert_eq!(s.key.put(&id, claim).await.0, 200);
    assert_eq!(s.key.get(&format!("/{id}")).await.0, 200);
    assert_eq!(s.other.get(&format!("/{id}")).await.0, 404);
}
