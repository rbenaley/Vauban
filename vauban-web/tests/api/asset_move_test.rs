//! An asset that moves keeps its secret and the identity accepted for it.
//!
//! The secret is protected by that identity, which each proxy checks before
//! it sends anything. The refusal itself is tested where the handshake is:
//! `connect_with_mismatched_host_key_refuses_kex` (SSH),
//! `attack_target_host_key_mismatch_closes_both_sides` (SFTP),
//! `pinning_handshake_fails_when_spki_differs` (RDP),
//! `e2e_discover_refuses_missing_or_wrong_pin` (MCP),
//! `tls_pin_mismatch_is_rejected` and `ssh_host_key_mismatch_is_rejected`
//! (SQL, direct and through a gateway). Here: what a move leaves in the row,
//! and how the asset is marked afterwards.

use chrono::Utc;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;

use super::provision_scope_test::{Scene, scene, ssh};
use crate::common::provisioning_mocks as mocks;
use crate::common::test_db;
use crate::fixtures::create_test_session_with_uuid;
use shared::messages::{AuditEventType, SftpCloseCause};
use vauban_web::models::asset::TrustAnchorFlag;
use vauban_web::schema::assets;
use vauban_web::services::{asset_credentials, sftp_mandate, target_identity};

const PASSWORD: &str = "S3cr3t|value";
const PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const OTHER_PIN: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";

async fn config_of(conn: &mut AsyncPgConnection, id: &str) -> Value {
    row(conn, id).await.2
}

async fn row(conn: &mut AsyncPgConnection, id: &str) -> (i32, String, Value, Option<i32>) {
    assets::table
        .filter(assets::uuid.eq(Uuid::parse_str(id).expect("uuid")))
        .select((
            assets::id,
            assets::hostname,
            assets::connection_config,
            assets::db_route_revision,
        ))
        .first(conn)
        .await
        .expect("asset row")
}

fn body(kind: &str, extra: Value) -> Value {
    let mut body = ssh(kind);
    body["asset_type"] = json!(kind);
    for (key, value) in extra.as_object().expect("object") {
        body[key] = value.clone();
    }
    body
}

fn sql(kind: &str) -> Value {
    body(
        kind,
        json!({
            "db_route_mode": "direct_tls",
            "db_tls_server_name": "db01.contoso.com",
            "db_tls_cert_pin": "ab".repeat(32),
            "db_role": "app",
            "credentials": { "password": PASSWORD },
        }),
    )
}

/// One asset per protocol, each with a secret and an accepted identity.
async fn each_protocol(s: &mut Scene) -> Vec<(&'static str, String)> {
    let login = json!({ "credentials": { "username": "ops", "password": PASSWORD } });
    let mut made = Vec::new();
    for (kind, asset) in [
        ("ssh", body("ssh", login.clone())),
        ("rdp", body("rdp", login)),
        ("mcp", body("mcp", json!({ "mcp_tls_spki": PIN }))),
        ("mysql", sql("mysql")),
        ("postgres", sql("postgres")),
    ] {
        let id = s.admin.created(asset).await;
        let mut config = config_of(&mut s.conn, &id).await;
        match kind {
            "ssh" => config["ssh_host_key"] = json!("ssh-ed25519 AAAA"),
            "rdp" => config["rdp_server_cert_spki"] = json!(PIN),
            // The API takes no upstream secret: as the form stores it.
            "mcp" => config["password"] = json!("v1:AAAAAAAAAAAAAAAAAAAAAAAA"),
            _ => {}
        }
        diesel::update(assets::table.filter(assets::uuid.eq(Uuid::parse_str(&id).expect("uuid"))))
            .set(assets::connection_config.eq(config))
            .execute(&mut s.conn)
            .await
            .expect("pin");
        made.push((kind, id));
    }
    made
}

/// Name, host and port change; the secret is neither lost nor asked again,
/// and the accepted identity stays.
#[tokio::test]
#[serial]
async fn a_moved_asset_with_the_same_identity_keeps_its_secret() {
    let mut s = scene().await;
    for (kind, id) in each_protocol(&mut s).await {
        let (_, _, before, revision) = row(&mut s.conn, &id).await;
        assert!(before["password"].is_string(), "{kind}");
        for change in [
            json!({ "name": format!("moved-{kind}-{id}") }),
            json!({ "hostname": format!("  new-{kind}.contoso.com ") }),
            json!({ "port": 4022 }),
            json!({ "hostname": "192.0.2.10", "port": 4023 }),
        ] {
            let (status, answer) = s.admin.put(&id, change.clone()).await;
            assert_eq!(status, 200, "{kind} {change}: {answer}");
            let (_, host, after, _) = row(&mut s.conn, &id).await;
            assert_eq!(after, before, "{kind} {change}");
            assert_eq!(host, host.trim(), "{kind}: stored without spaces");
        }
        // A mandate issued for the former address opens nothing.
        let (_, _, _, now) = row(&mut s.conn, &id).await;
        assert_eq!(now.is_some(), revision.is_some(), "{kind}");
        assert!(now >= revision, "{kind}");
        assert_eq!(now > revision, revision.is_some(), "{kind}");
    }
    test_db::cleanup(&mut s.conn).await;
}

/// The server at the new address shows another identity: the proxy refused
/// it, the asset is marked, and the identity accepted before is still the
/// only one a connection is opened with.
#[tokio::test]
#[serial]
async fn attack_a_moved_asset_sends_no_secret_to_another_server() {
    let mut s = scene().await;
    let state = &s.app.app_state;
    for (kind, id) in each_protocol(&mut s).await {
        let host = format!("evil-{kind}.contoso.com");
        let (status, _) = s.admin.put(&id, json!({ "hostname": host })).await;
        assert_eq!(status, 200, "{kind}");
        let (asset_id, _, before, _) = row(&mut s.conn, &id).await;
        let flag = match kind {
            "ssh" => TrustAnchorFlag::SshHostKeyMismatch,
            "rdp" => TrustAnchorFlag::RdpServerCertMismatch,
            "mcp" => TrustAnchorFlag::McpServerCertMismatch,
            _ => TrustAnchorFlag::SqlServerCertMismatch,
        };
        let pin = flag.pin_in(&before).expect("a pin").to_string();
        match kind {
            // What the SSH proxy reports of an SFTP connection.
            "ssh" => {
                use vauban_web::schema::users;
                let user: i32 = users::table
                    .select(users::id)
                    .first(&mut s.conn)
                    .await
                    .expect("a user");
                let (_, session) =
                    create_test_session_with_uuid(&mut s.conn, user, asset_id, "sftp", "active")
                        .await;
                sftp_mandate::on_closed(
                    state,
                    sftp_mandate::ClosedReport {
                        session_id: &session.to_string(),
                        cause: SftpCloseCause::HostKeyMismatch,
                        bytes_read: 0,
                        bytes_written: 0,
                        requests: 0,
                        recording_dir: "",
                    },
                )
                .await;
            }
            "mysql" | "postgres" => {
                // Another failure says nothing of who the server is.
                target_identity::after_route_test(
                    state,
                    &id,
                    Utc::now(),
                    Some("my_engine_refused"),
                )
                .await;
                assert!(!flag.is_raised(&config_of(&mut s.conn, &id).await));
                target_identity::after_route_test(state, &id, Utc::now(), Some("tls_pin_mismatch"))
                    .await;
            }
            _ => {
                let asset = Uuid::parse_str(&id).expect("uuid");
                target_identity::mark(state, asset, flag, &before).await;
            }
        }
        let marked = config_of(&mut s.conn, &id).await;
        assert!(flag.is_raised(&marked), "{kind}: {marked}");
        assert_eq!(flag.pin_in(&marked), Some(pin.as_str()), "{kind}");
        assert_eq!(marked["password"], before["password"], "{kind}");
        // Nor does the move back to a good address lift the mark by itself.
        let (status, _) = s.admin.put(&id, json!({ "port": 4022 })).await;
        assert_eq!(status, 200);
        assert!(flag.is_raised(&config_of(&mut s.conn, &id).await), "{kind}");
    }
    test_db::cleanup(&mut s.conn).await;
}

/// Accepting another certificate lifts the mark, and so does the accepted
/// one seen again.
#[tokio::test]
#[serial]
async fn the_mark_goes_with_the_identity_it_was_about() {
    let mut s = scene().await;
    let state = &s.app.app_state;
    let all = each_protocol(&mut s).await;
    let of = |wanted: &str| {
        let found = all.iter().find(|(kind, _)| *kind == wanted);
        found.expect("asset").1.clone()
    };
    let (mcp, pg) = (of("mcp"), of("postgres"));
    let asset = Uuid::parse_str(&mcp).expect("uuid");
    let flag = TrustAnchorFlag::McpServerCertMismatch;
    let seen = config_of(&mut s.conn, &mcp).await;
    target_identity::mark(state, asset, flag, &seen).await;
    // The same pin again accepts nothing new.
    s.admin.put(&mcp, json!({ "mcp_tls_spki": PIN })).await;
    assert!(flag.is_raised(&config_of(&mut s.conn, &mcp).await));
    // SECURITY: another pin is another server: the stored secret goes there
    // only when the user says so.
    let other = json!({ "mcp_tls_spki": OTHER_PIN });
    let (status, said) = s.admin.put(&mcp, other).await;
    assert_eq!(status, 409, "{said}");
    assert_eq!(flag.pin_in(&config_of(&mut s.conn, &mcp).await), Some(PIN));
    let other = json!({ "mcp_tls_spki": OTHER_PIN, "confirm_route_change": true });
    let (status, _) = s.admin.put(&mcp, other).await;
    assert_eq!(status, 200);
    assert!(!flag.is_raised(&config_of(&mut s.conn, &mcp).await));
    // A refusal observed against the former pin is late: no mark.
    target_identity::mark(state, asset, flag, &seen).await;
    assert!(!flag.is_raised(&config_of(&mut s.conn, &mcp).await));

    let flag = TrustAnchorFlag::SqlServerCertMismatch;
    target_identity::after_route_test(state, &pg, Utc::now(), Some("tls_name_mismatch")).await;
    assert!(flag.is_raised(&config_of(&mut s.conn, &pg).await));
    target_identity::after_route_test(state, &pg, Utc::now(), None).await;
    assert!(!flag.is_raised(&config_of(&mut s.conn, &pg).await));
    test_db::cleanup(&mut s.conn).await;
}

/// The identity of a SQL server is made of settings: who changes them while
/// a secret is kept says so, and the audit log keeps it.
#[tokio::test]
#[serial]
async fn attack_a_sql_route_changed_without_a_confirmation_is_rejected() {
    let mut s = scene().await;
    let gateway = s.admin.created(ssh("gw")).await;
    super::provision_scope_test::pin(&mut s.conn, &gateway).await;
    let id = s.admin.created(sql("postgres")).await;
    let ca = include_str!("../../../shared/tests/fixtures/db_test_ca.pem");
    let mut confirmed = 0;
    for (change, named) in [
        (
            json!({ "db_tls_server_name": "db02.contoso.com" }),
            json!(["tls_server_name"]),
        ),
        (json!({ "db_tls_ca_pem": ca }), json!(["tls_ca"])),
        (json!({ "db_tls_cert_pin": "" }), json!(["tls_pin"])),
        (
            json!({ "db_route_mode": "ssh_tls", "db_gateway_asset_uuid": gateway }),
            json!(["route_mode", "gateway"]),
        ),
    ] {
        let before = config_of(&mut s.conn, &id).await;
        let (status, answer) = s.admin.put(&id, change.clone()).await;
        assert_eq!(status, 409, "{change}: {answer}");
        assert!(
            answer
                .to_string()
                .contains(asset_credentials::ROUTE_NOT_CONFIRMED),
            "{answer}"
        );
        assert_eq!(config_of(&mut s.conn, &id).await, before, "{change}");

        let mut again = change.clone();
        again["confirm_route_change"] = json!(true);
        let (status, answer) = s.admin.put(&id, again).await;
        assert_eq!(status, 200, "{change}: {answer}");
        let after = config_of(&mut s.conn, &id).await;
        assert_eq!(after["password"], before["password"], "{change}");
        confirmed += 1;
        let lines = mocks::audit_events(AuditEventType::AssetUpdated, &s.admin.owner, 1).await;
        let kept: Vec<_> = lines
            .iter()
            .filter(|line| line["asset"] == json!(id) && line["secret_kept_over"].is_array())
            .collect();
        assert_eq!(kept.len(), confirmed, "{kept:?}");
        assert_eq!(kept[confirmed - 1]["secret_kept_over"], named);
    }
    // A new secret in the same request goes where it was typed for.
    let (status, answer) = s
        .admin
        .put(
            &id,
            json!({
                "db_tls_server_name": "db03.contoso.com",
                "credentials": { "password": "another" },
            }),
        )
        .await;
    assert_eq!(status, 200, "{answer}");
    test_db::cleanup(&mut s.conn).await;
}

/// SECURITY: behind a gateway without TLS, the address on the gateway is all
/// that names the SQL server. Whoever listens on another port of it would be
/// sent the password of the role.
#[tokio::test]
#[serial]
async fn attack_a_loopback_port_changed_without_confirmation_is_rejected() {
    let mut s = scene().await;
    let gateway = s.admin.created(ssh("loopback-gw")).await;
    diesel::update(assets::table.filter(assets::uuid.eq(Uuid::parse_str(&gateway).expect("uuid"))))
        .set(assets::connection_config.eq(json!({ "ssh_host_key": "ssh-ed25519 AAAA" })))
        .execute(&mut s.conn)
        .await
        .expect("pin");
    let asset = body(
        "postgres",
        json!({
            "hostname": "127.0.0.1",
            "db_route_mode": "ssh_loopback",
            "db_gateway_asset_uuid": gateway,
            "db_role": "app",
            "credentials": { "password": PASSWORD },
        }),
    );
    let id = s.admin.created(asset).await;
    let (status, answer) = s.admin.put(&id, json!({ "port": 15432 })).await;
    assert_eq!(status, 409, "{answer}");
    let confirmed = json!({ "port": 15432, "confirm_route_change": true });
    let (status, answer) = s.admin.put(&id, confirmed).await;
    assert_eq!(status, 200, "{answer}");
    let lines = mocks::audit_events(AuditEventType::AssetUpdated, &s.admin.owner, 1).await;
    let kept = lines
        .iter()
        .find(|line| line["asset"] == json!(id) && line["secret_kept_over"].is_array())
        .expect("the log says the secret was kept");
    assert_eq!(kept["secret_kept_over"], json!(["address"]));
    // A name alone moves nothing.
    let name = json!({ "name": format!("loopback-{id}") });
    assert_eq!(s.admin.put(&id, name).await.0, 200);
    test_db::cleanup(&mut s.conn).await;
}

/// SECURITY: a refusal that arrives after the new identity was accepted is
/// about the former one. Nor does a test that began before lift a mark.
#[tokio::test]
#[serial]
async fn attack_a_late_refusal_never_marks_the_new_pin() {
    use vauban_web::schema::users;
    let mut s = scene().await;
    let state = &s.app.app_state;
    let all = each_protocol(&mut s).await;
    let of = |wanted: &str| {
        let found = all.iter().find(|(kind, _)| *kind == wanted);
        found.expect("asset").1.clone()
    };
    let ssh = of("ssh");
    let user: i32 = users::table
        .select(users::id)
        .first(&mut s.conn)
        .await
        .expect("a user");
    let (asset_id, _, _, _) = row(&mut s.conn, &ssh).await;
    let (_, session) =
        create_test_session_with_uuid(&mut s.conn, user, asset_id, "sftp", "active").await;
    // The new key is accepted while the connection is refused.
    let accepted = vauban_web::models::asset::ConfigPatch::new()
        .set("ssh_host_key", "ssh-ed25519 BBBB")
        .stamped_by(None);
    let asset = Uuid::parse_str(&ssh).expect("uuid");
    vauban_web::models::asset::patch_connection_config(&mut s.conn, asset, &accepted)
        .await
        .expect("accepted");
    let flag = TrustAnchorFlag::SshHostKeyMismatch;
    target_identity::mark_target_of(state, &session.to_string(), flag).await;
    assert!(!flag.is_raised(&config_of(&mut s.conn, &ssh).await));

    let (pg, flag) = (of("postgres"), TrustAnchorFlag::SqlServerCertMismatch);
    let before = Utc::now() - chrono::Duration::minutes(5);
    let code = Some("tls_pin_mismatch");
    target_identity::after_route_test(state, &pg, before, code).await;
    assert!(!flag.is_raised(&config_of(&mut s.conn, &pg).await));
    target_identity::after_route_test(state, &pg, Utc::now(), code).await;
    assert!(flag.is_raised(&config_of(&mut s.conn, &pg).await));
    target_identity::after_route_test(state, &pg, before, None).await;
    assert!(flag.is_raised(&config_of(&mut s.conn, &pg).await));
    test_db::cleanup(&mut s.conn).await;
}

/// Names and hosts are checked as they are stored; a group that is gone is
/// not joined.
#[tokio::test]
#[serial]
async fn an_asset_is_checked_as_it_is_stored() {
    use crate::fixtures::{asset_group_id_by_uuid, create_test_asset_group, unique_name};
    use vauban_web::schema::asset_groups;
    let mut s = scene().await;
    for empty in ["", "   ", "<b></b>"] {
        let mut asset = ssh("blank");
        asset["name"] = json!(empty);
        let (status, answer) = s.admin.create(asset).await;
        assert_eq!(status, 400, "{empty:?}: {answer}");
    }
    let mut asset = ssh("spaced");
    let host = asset["hostname"].as_str().expect("host").to_string();
    asset["hostname"] = json!(format!("  {host}  "));
    let id = s.admin.created(asset).await;
    assert_eq!(row(&mut s.conn, &id).await.1, host);
    for empty in ["", "   ", "<b></b>"] {
        let (status, answer) = s.admin.put(&id, json!({ "name": empty })).await;
        assert_eq!(status, 400, "{empty:?}: {answer}");
    }

    let group = create_test_asset_group(&mut s.conn, &unique_name("gone")).await;
    let group = asset_group_id_by_uuid(&mut s.conn, &group).await;
    diesel::update(asset_groups::table.filter(asset_groups::id.eq(group)))
        .set(asset_groups::is_deleted.eq(true))
        .execute(&mut s.conn)
        .await
        .expect("delete the group");
    for unknown in [group, i32::MAX] {
        let mut asset = ssh("orphan");
        asset["group_ids"] = json!([unknown]);
        let name = asset["name"].as_str().expect("name").to_string();
        let (status, answer) = s.admin.create(asset).await;
        assert_eq!(status, 400, "{answer}");
        let left: i64 = assets::table
            .filter(assets::name.eq(name))
            .count()
            .get_result(&mut s.conn)
            .await
            .expect("count");
        assert_eq!(left, 0);
    }
    test_db::cleanup(&mut s.conn).await;
}

/// Eight administrators move one asset at once: whoever wins, the secret and
/// the accepted identity are the ones it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_concurrent_moves_never_lose_the_secret_nor_the_pin() {
    let mut s = scene().await;
    let (_, id) = each_protocol(&mut s).await.swap_remove(0);
    let before = config_of(&mut s.conn, &id).await;
    let moves = (0..8).map(|n| {
        let (api, id) = (&s.admin, id.clone());
        async move {
            let host = format!("srv{n:02}.contoso.com");
            api.put(&id, json!({ "hostname": host })).await.0
        }
    });
    let answers = futures_util::future::join_all(moves).await;
    assert!(answers.contains(&200), "{answers:?}");
    assert!(
        answers.iter().all(|s| [200, 409].contains(s)),
        "{answers:?}"
    );
    assert_eq!(config_of(&mut s.conn, &id).await, before);
    test_db::cleanup(&mut s.conn).await;
}

/// Only a provisioning key forgets the identity of an asset it moves.
#[test]
fn pins_are_forgotten_for_a_provisioning_key_only() {
    let api = include_str!("../../src/handlers/api/manage_assets.rs");
    let web = include_str!("../../src/handlers/web/manage_assets.rs");
    assert!(!web.contains("forget_pins"));
    assert_eq!(api.matches("forget_pins(").count(), 1);
    let (head, _) = api.split_once("forget_pins(").expect("one call");
    let guard = head
        .rfind("caller.provision_key().is_some()")
        .expect("guard");
    assert!(
        !head[guard..].contains("\n    }\n"),
        "the call left the block of the provisioning key"
    );
}
