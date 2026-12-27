//! The scope of a provisioning key under contention: an asset joining a
//! group, a gateway being moved, a key being revoked.

use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncConnection, RunQueryDsl};
use serde_json::json;
use serial_test::serial;
use std::time::Duration;
use uuid::Uuid;

use super::provision_scope_test::{asset_id, join_group, pin, scene, ssh};
use crate::fixtures::{asset_group_id_by_uuid, create_test_asset_group, unique_name};

/// The person who adds the asset to a group holds the transaction open;
/// the key writes meanwhile. The write waits, then sees the group.
#[tokio::test]
#[serial]
async fn battle_a_write_waits_for_a_membership_being_added_then_is_rejected() {
    use vauban_web::schema::asset_asset_groups as aag;
    let mut s = scene().await;
    let id = s.key.created(ssh("race")).await;
    let internal = asset_id(&mut s.conn, &id).await;
    let group = create_test_asset_group(&mut s.conn, &unique_name("race")).await;
    let group = asset_group_id_by_uuid(&mut s.conn, &group).await;

    let mut person = s.app.get_conn().await;
    let key = s.key.clone();
    let target = id.clone();
    let (inserted, has_inserted) = tokio::sync::oneshot::channel();
    let write = async move {
        has_inserted.await.expect("the row is inserted");
        key.put(&target, json!({ "description": "too late" })).await
    };
    let join = person.transaction::<_, diesel::result::Error, _>(|conn| {
        Box::pin(async move {
            diesel::insert_into(aag::table)
                .values((aag::asset_id.eq(internal), aag::asset_group_id.eq(group)))
                .execute(conn)
                .await?;
            inserted.send(()).expect("tell the key");
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(())
        })
    });
    let ((status, body), joined) = tokio::join!(write, join);
    joined.expect("the membership is committed");
    assert_eq!(status, 409, "{body}");
    let (_, body) = s.key.get(&format!("/{id}")).await;
    assert_eq!(body["description"], json!(null));
}

/// Many writes against one join: once the join is committed, no write
/// succeeds any more.
#[tokio::test]
#[serial]
async fn battle_no_write_succeeds_after_the_asset_joined() {
    let mut s = scene().await;
    for round in 0..4 {
        let id = s.key.created(ssh("flood")).await;
        let writes = (0..12).map(|n| {
            let (key, id) = (s.key.clone(), id.clone());
            async move {
                key.put(&id, json!({ "description": format!("w{n}") }))
                    .await
                    .0
            }
        });
        let join = join_group(&mut s.conn, &id);
        let (statuses, _) = tokio::join!(futures_util::future::join_all(writes), join);
        assert!(
            statuses.iter().all(|s| matches!(s, 200 | 409)),
            "round {round}: {statuses:?}"
        );
        let (_, frozen) = s.key.get(&format!("/{id}")).await;
        assert_eq!(s.key.put(&id, json!({ "description": "x" })).await.0, 409);
        let (_, after) = s.key.get(&format!("/{id}")).await;
        assert_eq!(frozen["updated_at"], after["updated_at"]);
    }
}

/// An administrator moves a gateway while assets are attached to it and
/// detached from it: nobody waits for ever, and nothing is a 500 (a
/// deadlock would be one).
#[tokio::test]
#[serial]
async fn battle_gateway_moves_and_sql_attachments_do_not_deadlock() {
    let mut s = scene().await;
    let gateways = [
        s.key.created(ssh("gw-a")).await,
        s.key.created(ssh("gw-b")).await,
    ];
    for gateway in &gateways {
        pin(&mut s.conn, gateway).await;
    }
    let mut sql = Vec::new();
    for n in 0..3 {
        sql.push(
            s.key
                .created(json!({
                    "name": unique_name("pg"),
                    "hostname": "127.0.0.1",
                    "asset_type": "postgres",
                    "db_route_mode": "ssh_loopback",
                    "db_gateway_asset_uuid": gateways[n % 2],
                    "db_role": "app",
                }))
                .await,
        );
    }
    let moves = (0..10).map(|n| {
        let (admin, gateway) = (s.admin.clone(), gateways[n % 2].clone());
        async move { admin.put(&gateway, json!({ "port": 2200 + n })).await }
    });
    let attachments = (0..18).map(|n| {
        let (key, id, gateway) = (
            s.key.clone(),
            sql[n % 3].clone(),
            gateways[(n / 3) % 2].clone(),
        );
        async move {
            key.put(&id, json!({ "db_gateway_asset_uuid": gateway }))
                .await
        }
    });
    let all = async {
        tokio::join!(
            futures_util::future::join_all(moves),
            futures_util::future::join_all(attachments)
        )
    };
    let (moved, attached) = tokio::time::timeout(Duration::from_secs(30), all)
        .await
        .expect("no one waits for ever");
    for (status, body) in moved.iter().chain(&attached) {
        assert!(matches!(status, 200 | 409), "{status} {body}");
    }
}

/// Once the revocation is committed, the key does nothing more.
#[tokio::test]
#[serial]
async fn battle_a_revoked_key_writes_nothing_more() {
    use vauban_web::schema::{api_keys, assets};
    let mut s = scene().await;
    let id = s.key.created(ssh("revoked")).await;
    let writes = (0..12).map(|n| {
        let (key, id) = (s.key.clone(), id.clone());
        async move {
            key.put(&id, json!({ "description": format!("w{n}") }))
                .await
                .0
        }
    });
    let revoke = diesel::update(api_keys::table.filter(api_keys::uuid.eq(s.key.key_uuid)))
        .set(api_keys::is_active.eq(false))
        .execute(&mut s.conn);
    let (statuses, revoked) = tokio::join!(futures_util::future::join_all(writes), revoke);
    assert_eq!(revoked.expect("revoke"), 1);
    assert!(
        statuses.iter().all(|s| matches!(s, 200 | 401 | 409)),
        "{statuses:?}"
    );
    assert_eq!(s.key.put(&id, json!({ "description": "x" })).await.0, 401);
    let description: Option<String> = assets::table
        .filter(assets::uuid.eq(Uuid::parse_str(&id).expect("uuid")))
        .select(assets::description)
        .first(&mut s.conn)
        .await
        .expect("description");
    assert_ne!(description.as_deref(), Some("x"));
}
