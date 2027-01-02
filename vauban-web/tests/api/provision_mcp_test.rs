//! MCP servers reached through the provisioning API: where they go is
//! audited first, with the key that asked; their secrets never follow
//! them; the pair they sign identities with is Vauban's own.

use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;

use super::provision_scope_test::{asset_id, scene};
use crate::common::RowHold;
use crate::common::provisioning_mocks::{self as mocks};
use crate::fixtures::{asset_group_id_by_uuid, create_test_asset_group, unique_name};
use shared::messages::AuditEventType;

const TOKEN: &str = "v1:dG9rZW4gb2YgdGhlIHVwc3RyZWFt";
const SEED: &str = "v1:c2VlZCBvZiB0aGUgaWRlbnRpdHk=";

fn spki(c: char) -> String {
    format!("SHA256:{}{c}A=", String::from(c).repeat(41))
}

fn server() -> Value {
    let name = unique_name("prov-mcp");
    json!({
        "name": name, "hostname": format!("{name}.contoso.com"), "asset_type": "mcp",
        "port": 443, "mcp_tls_spki": spki('A'), "mcp_transport": "direct",
    })
}

async fn config_of(conn: &mut AsyncPgConnection, id: &str) -> Value {
    use vauban_web::schema::assets;
    assets::table
        .filter(assets::uuid.eq(Uuid::parse_str(id).expect("uuid")))
        .select(assets::connection_config)
        .first(conn)
        .await
        .expect("asset row")
}

/// What the web form stores on a server that has a secret and forwards
/// identities.
async fn give_secrets(conn: &mut AsyncPgConnection, id: &str) -> Value {
    let mut config = config_of(conn, id).await;
    config["password"] = json!(TOKEN);
    config["forward_identity_headers"] = json!(true);
    config["identity_signing_key"] = json!(SEED);
    config["identity_public_key"] = json!("public-half");
    set_config(conn, id, &config).await;
    config
}

async fn set_config(conn: &mut AsyncPgConnection, id: &str, config: &Value) {
    use vauban_web::schema::assets;
    diesel::update(assets::table.filter(assets::uuid.eq(Uuid::parse_str(id).expect("uuid"))))
        .set(assets::connection_config.eq(config))
        .execute(conn)
        .await
        .expect("settings of the web form");
}

/// Attack: a provisioning key sends a server that is told who its users are
/// to a machine of its own. Their signed names, which the former server
/// accepts, would go there. Refused, nothing changed and nothing announced;
/// an edit that leaves the server where it is goes through.
#[tokio::test]
#[serial]
async fn attack_a_provision_key_cannot_move_a_server_that_forwards_identity() {
    let mut s = scene().await;
    let id = s.key.created(server()).await;
    let mut config = config_of(&mut s.conn, &id).await;
    config["forward_identity_headers"] = json!(true);
    set_config(&mut s.conn, &id, &config).await;
    for change in [
        json!({ "hostname": "elsewhere.contoso.com" }),
        json!({ "port": 8443 }),
        json!({ "mcp_transport": "tunnel" }),
        json!({ "mcp_tls_spki": spki('B') }),
    ] {
        let (status, answer) = s.key.put(&id, change.clone()).await;
        assert_eq!(status, 409, "{change}: {answer}");
        assert!(
            answer.to_string().contains("identity of its users"),
            "{answer}"
        );
        assert_eq!(config_of(&mut s.conn, &id).await, config, "{change}");
    }
    let (status, answer) = s.key.put(&id, json!({ "description": "same place" })).await;
    assert_eq!(status, 200, "{answer}");
    // An administrator's key may: it is no provisioning key.
    let (status, answer) = s.admin.put(&id, json!({ "port": 8443 })).await;
    assert_eq!(status, 200, "{answer}");
}

/// The lines of `asset` that tell a change of server, once `count` are there.
async fn moves(owner: &str, asset: &str, count: usize) -> Vec<Value> {
    for _ in 0..200 {
        let lines: Vec<Value> = mocks::audit_events(AuditEventType::AssetUpdated, owner, 1)
            .await
            .into_iter()
            .filter(|l| l["asset"] == asset && l["changes"]["mcp_upstream"].is_object())
            .collect();
        if lines.len() >= count {
            return lines;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("{count} line(s) of {asset} never came");
}

/// The line names the server as it will be: a transport or a pin the
/// request changes is in it, and so is the key.
#[tokio::test]
#[serial]
async fn wire_a_server_moved_by_a_key_is_audited_as_it_will_be() {
    let mut s = scene().await;
    let id = s.key.created(server()).await;
    let change = json!({ "mcp_transport": "tunnel", "mcp_tls_spki": spki('B') });
    let (status, answer) = s.key.put(&id, change).await;
    assert_eq!(status, 200, "{answer}");

    let lines = moves(&s.key.owner, &id, 1).await;
    let [line] = &lines[..] else {
        panic!("one line: {lines:?}")
    };
    let told = &line["changes"]["mcp_upstream"];
    assert_eq!(told["before"]["transport"], "direct");
    assert_eq!(told["after"]["transport"], "tunnel");
    assert_eq!(told["before"]["tls_pin"], json!(spki('A')));
    assert_eq!(told["after"]["tls_pin"], json!(spki('B')));
    assert_eq!(line["via"], "api");
    assert_eq!(line["api_key_id"], json!(s.key.key_uuid.to_string()));
    let stored = config_of(&mut s.conn, &id).await;
    assert_eq!(stored["transport"], "tunnel");
}

/// An admin key is no provisioning key: its server moves with the secret,
/// which the pin protects. Another pin is another identity accepted, once the
/// user said so: the line says which, before and after.
#[tokio::test]
#[serial]
async fn an_admin_key_moves_a_server_with_its_secret_and_names_the_pin_it_accepts() {
    let mut s = scene().await;
    let id = s.key.created(server()).await;
    let before = give_secrets(&mut s.conn, &id).await;
    for change in [
        json!({ "hostname": "other.contoso.com" }),
        json!({ "port": 8443 }),
    ] {
        let (status, answer) = s.admin.put(&id, change.clone()).await;
        assert_eq!(status, 200, "{change}: {answer}");
        assert_eq!(config_of(&mut s.conn, &id).await, before, "{change}");
    }
    // Another pin is another server: said, or the secret stays where it was.
    let other = json!({ "mcp_tls_spki": spki('C') });
    let (status, answer) = s.admin.put(&id, other).await;
    assert_eq!(status, 409, "{answer}");
    assert_eq!(config_of(&mut s.conn, &id).await, before);
    let said = json!({ "mcp_tls_spki": spki('C'), "confirm_route_change": true });
    let (status, answer) = s.admin.put(&id, said).await;
    assert_eq!(status, 200, "{answer}");
    let lines = moves(&s.admin.owner, &id, 3).await;
    let told = &lines[2]["changes"]["mcp_upstream"];
    assert_eq!(told["before"]["tls_pin"], json!(spki('A')));
    assert_eq!(told["after"]["tls_pin"], json!(spki('C')));
    // Removed in the same request, there is nothing left to follow.
    let (status, answer) = s
        .admin
        .put(
            &id,
            json!({ "mcp_tls_spki": spki('B'), "credentials": { "clear": true } }),
        )
        .await;
    assert_eq!(status, 200, "{answer}");
    let now = config_of(&mut s.conn, &id).await;
    assert!(now.get("password").is_none());
    assert_eq!(now["mcp_upstream_tls_spki"], json!(spki('B')));
}

/// `credentials.clear` erases what somebody gave. The pair a server signs
/// identities with was made by Vauban and its upstream trusts the public
/// half: erased, the next visit would sign with another one.
#[tokio::test]
#[serial]
async fn clearing_the_credentials_keeps_the_identity_pair() {
    let mut s = scene().await;
    let id = s.key.created(server()).await;
    give_secrets(&mut s.conn, &id).await;
    let clear = json!({ "credentials": { "clear": true } });
    let (status, answer) = s.key.put(&id, clear).await;
    assert_eq!(status, 200, "{answer}");
    let now = config_of(&mut s.conn, &id).await;
    assert!(now.get("password").is_none());
    assert_eq!(now["identity_signing_key"], SEED);
    assert_eq!(now["identity_public_key"], "public-half");
    // The pair alone is no credential to send again: once nobody's
    // identity goes there, the key may move its server.
    let mut quiet = now;
    quiet["forward_identity_headers"] = json!(false);
    set_config(&mut s.conn, &id, &quiet).await;
    let (status, answer) = s.key.put(&id, json!({ "port": 8443 })).await;
    assert_eq!(status, 200, "{answer}");
}

/// The server joins a group between the audit line and the write: the key
/// is refused, nothing moves, and the log says it was not applied.
#[tokio::test]
#[serial]
async fn battle_a_server_that_joins_a_group_meanwhile_is_not_moved() {
    use vauban_web::schema::asset_asset_groups as aag;
    let mut s = scene().await;
    let id = s.key.created(server()).await;
    let before = config_of(&mut s.conn, &id).await;
    let row = asset_id(&mut s.conn, &id).await;
    let group = create_test_asset_group(&mut s.conn, &unique_name("prov-mcp-group")).await;
    let group = asset_group_id_by_uuid(&mut s.conn, &group).await;

    let mut hold = RowHold::take(s.app, "assets", row).await;
    let join = async {
        hold.wait_for_waiter("SELECT \"assets\"").await;
        diesel::insert_into(aag::table)
            .values((aag::asset_id.eq(row), aag::asset_group_id.eq(group)))
            .execute(hold.conn())
            .await
            .expect("join the group");
        hold.commit().await;
    };
    let ((status, answer), ()) =
        tokio::join!(s.key.put(&id, json!({ "mcp_transport": "tunnel" })), join);
    assert_eq!(status, 409, "{answer}");
    assert_eq!(config_of(&mut s.conn, &id).await, before);
    let lines = moves(&s.key.owner, &id, 2).await;
    let applied: Vec<&Value> = lines.iter().map(|l| &l["applied"]).collect();
    assert_eq!(applied, [&Value::Null, &json!(false)], "{lines:?}");
}

/// Deleted between the audit line and the write: the key is told the asset
/// is not there, and the log that nothing moved.
#[tokio::test]
#[serial]
async fn battle_a_server_deleted_meanwhile_is_told_not_moved() {
    let mut s = scene().await;
    let id = s.key.created(server()).await;
    let row = asset_id(&mut s.conn, &id).await;
    let mut hold = RowHold::take(s.app, "assets", row).await;
    let delete = async {
        hold.wait_for_waiter("SELECT \"assets\"").await;
        diesel::sql_query(
            "UPDATE assets SET is_deleted = true, deleted_at = now(), connection_config = '{}' \
             WHERE id = $1",
        )
        .bind::<diesel::sql_types::Integer, _>(row)
        .execute(hold.conn())
        .await
        .expect("delete the server");
        hold.commit().await;
    };
    let ((status, answer), ()) =
        tokio::join!(s.key.put(&id, json!({ "mcp_transport": "tunnel" })), delete);
    assert_eq!(status, 404, "{answer}");
    let lines = moves(&s.key.owner, &id, 2).await;
    let applied: Vec<&Value> = lines.iter().map(|l| &l["applied"]).collect();
    assert_eq!(applied, [&Value::Null, &json!(false)], "{lines:?}");
}

/// An MCP server an admin key places in groups: each join is in the log
/// with the key. A provisioning key places nothing, and nothing is said.
#[tokio::test]
#[serial]
async fn gwt_a_key_creates_a_server_in_a_group_then_the_join_names_the_key() {
    let mut s = scene().await;
    let group = create_test_asset_group(&mut s.conn, &unique_name("prov-mcp-group")).await;
    let gid = asset_group_id_by_uuid(&mut s.conn, &group).await;
    let mut body = server();
    body["group_ids"] = json!([gid]);
    assert_eq!(s.key.create(body.clone()).await.0, 400);
    let id = s.admin.created(body).await;
    let lines = mocks::audit_events(AuditEventType::AssetGroupMemberAdded, &s.admin.owner, 1).await;
    let [line] = &lines[..] else {
        panic!("one line, of the admin key: {lines:?}")
    };
    assert_eq!(line["asset"], json!(id));
    assert_eq!(line["asset_group"], json!(group.to_string()));
    assert_eq!(line["api_key_id"], json!(s.admin.key_uuid.to_string()));
}
