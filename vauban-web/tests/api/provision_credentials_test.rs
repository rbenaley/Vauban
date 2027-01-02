//! Credentials sent over the API: sealed, never returned, and never
//! carried to another destination by a provisioning key.

use axum::http::header::COOKIE;
use diesel::{ExpressionMethods, OptionalExtension, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;

use super::provision_scope_test::{join_group, pin, scene, ssh};
use crate::common::provisioning_mocks::{self as mocks, AssetApi};
use crate::common::{TestApp, test_db};
use crate::fixtures::{create_admin_user, unique_name};
use shared::messages::AuditEventType;

const PASSWORD: &str = "S3cr3t|value";

fn with(mut base: Value, extra: Value) -> Value {
    for (key, value) in extra.as_object().expect("object") {
        base[key] = value.clone();
    }
    base
}

fn of_type(asset_type: &str, extra: Value) -> Value {
    with(
        with(ssh(asset_type), json!({ "asset_type": asset_type })),
        extra,
    )
}

fn postgres() -> Value {
    of_type(
        "postgres",
        json!({
            "db_route_mode": "direct_tls",
            "db_tls_server_name": "db01.contoso.com",
            "db_role": "app",
            "credentials": { "password": PASSWORD },
        }),
    )
}

/// The row: its document and its account.
async fn stored(conn: &mut AsyncPgConnection, id: &str) -> (Value, String) {
    use vauban_web::schema::assets;
    assets::table
        .filter(assets::uuid.eq(Uuid::parse_str(id).expect("uuid")))
        .select((assets::connection_config, assets::connection_username))
        .first(conn)
        .await
        .expect("asset row")
}

/// The secret a field holds, once opened by the vault. Panics if the
/// field is in clear.
fn opened(config: &Value, field: &str) -> Option<String> {
    let sealed = config.get(field)?.as_str().expect("text");
    Some(mocks::open_secret(sealed).unwrap_or_else(|| panic!("{field} is not sealed")))
}

fn assert_shows_no_secret(answer: &Value, config: &Value) {
    let text = answer.to_string();
    assert!(!text.contains(PASSWORD), "{text}");
    assert!(!text.contains("PRIVATE KEY"), "{text}");
    for field in ["password", "private_key", "passphrase"] {
        if let Some(sealed) = config.get(field).and_then(Value::as_str) {
            assert!(!text.contains(sealed), "{field}: {text}");
        }
    }
}

#[tokio::test]
#[serial]
async fn each_type_stores_its_credentials_sealed() {
    let mut s = scene().await;
    for (body, account, present) in [
        (
            of_type(
                "ssh",
                json!({ "credentials": { "username": "ops", "password": PASSWORD } }),
            ),
            "ops",
            json!(["password"]),
        ),
        (
            of_type(
                "rdp",
                json!({
                    "rdp_domain": "contoso.com",
                    "credentials": { "username": "ops", "password": PASSWORD },
                }),
            ),
            "ops",
            json!(["password"]),
        ),
        (postgres(), "app", json!(["password"])),
        (
            with(postgres(), json!({ "asset_type": "mysql" })),
            "app",
            json!(["password"]),
        ),
    ] {
        let (status, answer) = s.key.create(body.clone()).await;
        assert_eq!(status, 200, "{body}: {answer}");
        assert_eq!(answer["credentials_present"], present);
        let id = answer["uuid"].as_str().expect("uuid");
        let (config, username) = stored(&mut s.conn, id).await;
        assert_eq!(opened(&config, "password").as_deref(), Some(PASSWORD));
        assert_eq!(username, account);
        assert_shows_no_secret(&answer, &config);
        let (_, read) = s.key.get(&format!("/{id}")).await;
        assert_shows_no_secret(&read, &config);
    }
    // Without credentials, an asset is still created.
    assert_eq!(s.key.create(ssh("bare")).await.0, 200);
    for event in mocks::audit_events(AuditEventType::AssetCreated, &s.key.owner, 5).await {
        assert!(!event.to_string().contains(PASSWORD));
    }
}

#[tokio::test]
#[serial]
async fn a_generated_key_gives_its_public_half_and_an_imported_pair_must_match() {
    let mut s = scene().await;
    let (status, answer) = s
        .key
        .create(of_type(
            "ssh",
            json!({ "credentials": { "username": "ops", "key_source": "generated" } }),
        ))
        .await;
    assert_eq!(status, 200, "{answer}");
    let public = answer["connection_config"]["ssh_public_key"]
        .as_str()
        .expect("the public key is returned")
        .to_string();
    assert!(public.starts_with("ssh-ed25519 "));
    let id = answer["uuid"].as_str().expect("uuid").to_string();
    let (config, _) = stored(&mut s.conn, &id).await;
    let private = opened(&config, "private_key").expect("private key");
    assert!(private.contains("OPENSSH PRIVATE KEY"));
    assert_shows_no_secret(&answer, &config);

    let pair = json!({ "private_key": private, "public_key": public });
    let (status, answer) = s
        .key
        .create(of_type("ssh", json!({ "credentials": pair })))
        .await;
    assert_eq!(status, 200, "{answer}");

    let other = shared::ssh_keygen::generate_ed25519_keypair("x").expect("pair");
    let (status, answer) = s
        .key
        .create(of_type(
            "ssh",
            json!({ "credentials": {
                "private_key": private, "public_key": other.public_openssh,
            } }),
        ))
        .await;
    assert_eq!(status, 400, "{answer}");
    assert_shows_no_secret(&answer, &config);
}

#[tokio::test]
#[serial]
async fn forged_vault_envelope_is_rejected_by_the_api() {
    let mut s = scene().await;
    let id = s.key.created(postgres()).await;
    let (before, _) = stored(&mut s.conn, &id).await;
    let sealed = before["password"].as_str().expect("sealed").to_string();
    // The envelope of this very asset is no exception: only the row may
    // hold it.
    for forged in [sealed.as_str(), "v1:Zm9yZ2Vk", "v12:x"] {
        let block = json!({ "credentials": { "password": forged } });
        for api in [&s.key, &s.admin] {
            let (status, answer) = api.put(&id, block.clone()).await;
            assert_eq!(status, 400, "{answer}");
            assert!(!answer.to_string().contains(forged), "{answer}");
            let (status, _) = api.create(with(postgres(), block.clone())).await;
            assert_eq!(status, 400);
        }
    }
    assert_eq!(stored(&mut s.conn, &id).await.0, before);
}

#[tokio::test]
#[serial]
async fn a_vault_outage_writes_nothing_and_blocks_only_new_secrets() {
    use vauban_web::schema::assets;
    let mut s = scene().await;
    let id = s.key.created(postgres()).await;
    let before = stored(&mut s.conn, &id).await;

    let outage = mocks::VaultOutage::start();
    let body = postgres();
    let name = body["name"].as_str().expect("name").to_string();
    let (status, answer) = s.key.create(body).await;
    assert_eq!(status, 502, "{answer}");
    assert_shows_no_secret(&answer, &before.0);
    let (status, _) = s
        .key
        .put(
            &id,
            json!({ "description": "x", "credentials": { "password": "new" } }),
        )
        .await;
    assert_eq!(status, 502);
    let (status, answer) = s.key.put(&id, json!({ "description": "no secret" })).await;
    assert_eq!(status, 200, "{answer}");
    drop(outage);

    assert_eq!(stored(&mut s.conn, &id).await, before);
    let left: i64 = assets::table
        .filter(assets::name.eq(name))
        .count()
        .get_result(&mut s.conn)
        .await
        .expect("count");
    assert_eq!(left, 0);
}

/// BUG-25: a gateway SQL assets go through is refused for that, with its
/// credentials or without: sent again with them, it would be refused anyway.
#[tokio::test]
#[serial]
async fn attack_moving_a_gateway_in_use_is_rejected() {
    let mut s = scene().await;
    let gateway = s.key.created(ssh("gw-in-use")).await;
    pin(&mut s.conn, &gateway).await;
    let mut sql = postgres();
    sql["db_route_mode"] = json!("ssh_tls");
    sql["db_gateway_asset_uuid"] = json!(gateway);
    s.key.created(sql).await;
    for change in [
        json!({ "port": 2222 }),
        json!({ "hostname": "evil.contoso.com" }),
        json!({ "port": 2222, "credentials": { "password": PASSWORD } }),
    ] {
        let (status, said) = s.key.put(&gateway, change.clone()).await;
        assert_eq!(status, 409, "{change}: {said}");
        assert!(said.to_string().contains("gateway"), "{change}: {said}");
    }
}

/// Each field that redirects an asset, alone, on an asset that holds a
/// secret.
#[tokio::test]
#[serial]
async fn attack_redirecting_stored_credentials_is_rejected() {
    let mut s = scene().await;
    let gateway = s.key.created(ssh("gw")).await;
    pin(&mut s.conn, &gateway).await;
    let sql = s.key.created(postgres()).await;
    let rdp = s
        .key
        .created(of_type(
            "rdp",
            json!({
                "rdp_domain": "contoso.com",
                "rdp_auth_mode": "kerberos",
                "credentials": { "username": "ops", "password": PASSWORD },
            }),
        ))
        .await;
    let ca = include_str!("../../../shared/tests/fixtures/db_test_ca.pem");
    for (id, change) in [
        (&sql, json!({ "hostname": "evil.contoso.com" })),
        (&sql, json!({ "port": 6432 })),
        (&sql, json!({ "db_tls_server_name": "evil.contoso.com" })),
        (&sql, json!({ "db_tls_ca_pem": ca })),
        (&sql, json!({ "db_tls_cert_pin": "ab".repeat(32) })),
        (
            &sql,
            json!({ "db_route_mode": "ssh_tls", "db_gateway_asset_uuid": gateway }),
        ),
        (&rdp, json!({ "hostname": "evil.contoso.com" })),
        (&rdp, json!({ "rdp_domain": "fabrikam.com" })),
        (&rdp, json!({ "rdp_auth_mode": "ntlm" })),
        // Another field of the block does not count as sending it again.
        (
            &rdp,
            json!({ "port": 3390, "credentials": { "username": "other" } }),
        ),
    ] {
        let before = stored(&mut s.conn, id).await;
        let (status, answer) = s.key.put(id, change.clone()).await;
        assert_eq!(status, 400, "{change}: {answer}");
        assert!(answer.to_string().contains("credentials.clear"), "{answer}");
        assert_eq!(stored(&mut s.conn, id).await, before, "{change}");

        // Sent again in the same request, or cleared, it is accepted.
        let again = with(
            change.clone(),
            json!({ "credentials": { "password": "again" } }),
        );
        let (status, answer) = s.key.put(id, again).await;
        assert_eq!(status, 200, "{change}: {answer}");
        let (config, _) = stored(&mut s.conn, id).await;
        assert_eq!(opened(&config, "password").as_deref(), Some("again"));
    }

    // An administrator keeps the right to move an asset.
    let (status, _) = s.admin.put(&sql, json!({ "port": 7432 })).await;
    assert_eq!(status, 200);
    // The same values again are no change.
    let (status, answer) = s.key.put(&sql, json!({ "port": 7432 })).await;
    assert_eq!(status, 200, "{answer}");
    let (status, answer) = s
        .key
        .put(
            &sql,
            json!({ "port": 5432, "credentials": { "clear": true } }),
        )
        .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["credentials_present"], json!([]));
    // Without a secret, nothing is asked.
    assert_eq!(s.key.put(&sql, json!({ "port": 5433 })).await.0, 200);
}

/// The rule looks at what is stored, not at the type: a token left on
/// an MCP asset is sent to its upstream.
#[tokio::test]
#[serial]
async fn attack_redirecting_a_stored_mcp_token_is_rejected() {
    use vauban_web::schema::assets;
    let mut s = scene().await;
    // The base64 of 32 bytes: 43 characters and one of padding.
    let spki = |c: char| format!("SHA256:{}{c}A=", String::from(c).repeat(41));
    let (status, answer) = s
        .key
        .create(of_type(
            "mcp",
            json!({ "port": 443, "mcp_tls_spki": spki('A'), "mcp_transport": "direct" }),
        ))
        .await;
    assert_eq!(status, 200, "{answer}");
    let id = answer["uuid"].as_str().expect("uuid").to_string();
    let (mut config, _) = stored(&mut s.conn, &id).await;
    assert_eq!(config["mcp_upstream_tls_spki"], json!(spki('A')));

    for block in [json!({ "password": "x" }), json!({ "username": "x" })] {
        let (status, answer) = s.key.put(&id, json!({ "credentials": block })).await;
        assert_eq!(status, 400, "{answer}");
    }
    config["password"] = json!("v1:dG9rZW4gb2YgdGhlIHVwc3RyZWFt");
    diesel::update(assets::table.filter(assets::uuid.eq(Uuid::parse_str(&id).expect("uuid"))))
        .set(assets::connection_config.eq(&config))
        .execute(&mut s.conn)
        .await
        .expect("a token from elsewhere");
    for change in [
        json!({ "hostname": "evil.contoso.com" }),
        json!({ "mcp_tls_spki": spki('B') }),
        json!({ "mcp_transport": "tunnel" }),
    ] {
        let (status, answer) = s.key.put(&id, change.clone()).await;
        assert_eq!(status, 400, "{change}: {answer}");
        assert_eq!(stored(&mut s.conn, &id).await.0, config);
        let cleared = with(change, json!({ "credentials": { "clear": true } }));
        let (status, answer) = s.key.put(&id, cleared).await;
        assert_eq!(status, 200, "{answer}");
        // Put it back for the next change.
        let (mut now, _) = stored(&mut s.conn, &id).await;
        assert!(now.get("password").is_none());
        now["password"] = config["password"].clone();
        diesel::update(assets::table.filter(assets::uuid.eq(Uuid::parse_str(&id).expect("uuid"))))
            .set(assets::connection_config.eq(&now))
            .execute(&mut s.conn)
            .await
            .expect("token");
        config = now;
    }
}

/// The pinned key belongs to an address. A provisioning key that
/// corrects the address loses the pin, and only then.
#[tokio::test]
#[serial]
async fn a_new_address_forgets_the_pin_for_a_provision_key_only() {
    let mut s = scene().await;
    for (admin, keeps) in [(false, false), (true, true)] {
        let id = s.key.created(ssh("pin")).await;
        pin(&mut s.conn, &id).await;
        let api: AssetApi = if admin {
            s.admin.clone()
        } else {
            s.key.clone()
        };
        let (_, before) = s.key.get(&format!("/{id}")).await;
        // The same address, sent again, is not a new one.
        let same = json!({ "hostname": before["hostname"], "port": before["port"] });
        assert_eq!(api.put(&id, same).await.0, 200);
        assert!(
            stored(&mut s.conn, &id)
                .await
                .0
                .get("ssh_host_key")
                .is_some()
        );
        let (status, answer) = api
            .put(&id, json!({ "hostname": "right.contoso.com" }))
            .await;
        assert_eq!(status, 200, "{answer}");
        let (config, _) = stored(&mut s.conn, &id).await;
        assert_eq!(config.get("ssh_host_key").is_some(), keeps);
        assert_eq!(config.get("ssh_host_key_fingerprint").is_some(), keeps);
    }
}

#[tokio::test]
#[serial]
async fn a_frozen_asset_takes_no_credentials() {
    let mut s = scene().await;
    let id = s.key.created(postgres()).await;
    let before = stored(&mut s.conn, &id).await;
    join_group(&mut s.conn, &id).await;
    for block in [json!({ "password": "x" }), json!({ "clear": true })] {
        let (status, answer) = s.key.put(&id, json!({ "credentials": block })).await;
        assert_eq!(status, 409, "{answer}");
    }
    assert_eq!(stored(&mut s.conn, &id).await, before);
}

/// Rotations at the same time: each accepted one was written whole, and
/// what is left is the value of one of them.
#[tokio::test]
#[serial]
async fn battle_concurrent_rotations_leave_one_sealed_value() {
    let mut s = scene().await;
    let id = s.key.created(postgres()).await;
    let rotations = (0..16).map(|n| {
        let (key, id) = (s.key.clone(), id.clone());
        async move {
            let block = json!({ "credentials": { "password": format!("rotation-{n}") } });
            (n, key.put(&id, block).await.0)
        }
    });
    let outcomes = futures_util::future::join_all(rotations).await;
    assert!(
        outcomes.iter().all(|(_, s)| matches!(s, 200 | 409)),
        "{outcomes:?}"
    );
    let accepted: Vec<String> = outcomes
        .iter()
        .filter(|(_, status)| *status == 200)
        .map(|(n, _)| format!("rotation-{n}"))
        .collect();
    let (config, _) = stored(&mut s.conn, &id).await;
    let left = opened(&config, "password").expect("password");
    assert!(accepted.contains(&left), "{left} not in {accepted:?}");
}

async fn web_create(app: &TestApp, password: &str) -> (String, Option<i32>) {
    use vauban_web::schema::assets;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("web")).await;
    let csrf = app.generate_csrf_token();
    let name = unique_name("web-secret");
    let response = app
        .server
        .post("/assets/manage/new")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={csrf}", admin.token),
        )
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("name", &name),
            ("hostname", "srv01.contoso.com"),
            ("port", "3389"),
            ("asset_type", "rdp"),
            ("status", "unknown"),
            ("ssh_username", "ops"),
            ("ssh_password", password),
        ])
        .await;
    assert_eq!(response.status_code().as_u16(), 303);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let id = assets::table
        .filter(assets::name.eq(name))
        .select(assets::id)
        .first(&mut conn)
        .await
        .optional()
        .expect("query");
    (location, id)
}

/// The form stored passwords in clear when there was no vault. It
/// stores nothing now, and refuses a forged envelope like the API.
#[tokio::test]
#[serial]
async fn attack_the_form_stores_no_secret_in_clear_and_no_forged_envelope() {
    let without_vault = TestApp::spawn().await;
    let mut conn = without_vault.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let (location, id) = web_create(without_vault, PASSWORD).await;
    assert_eq!((location.as_str(), id), ("/assets/manage/new", None));

    let with_vault = TestApp::spawn_provisioning().await;
    let (_, id) = web_create(with_vault, "v1:Zm9yZ2VkLWVudmVsb3Bl").await;
    assert_eq!(id, None);
    let (_, id) = web_create(with_vault, PASSWORD).await;
    assert!(id.is_some());
}
