//! Pinning an identity with its expected fingerprint, and testing the
//! connection of an asset, over the API.

use axum::http::header::AUTHORIZATION;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;

use super::provision_scope_test::{Scene, join_group, pin, scene, ssh};
use crate::common::provisioning_mocks::{self as mocks, AssetApi};
use crate::common::{DB_PROBE_BUSY_ROLE, DB_PROBE_REFUSED_ROLE, db_proxy_log};
use crate::fixtures::unique_name;
use shared::messages::AuditEventType;

fn of_type(asset_type: &str, extra: Value) -> Value {
    let mut body = ssh(asset_type);
    body["asset_type"] = json!(asset_type);
    for (key, value) in extra.as_object().expect("object") {
        body[key] = value.clone();
    }
    body
}

fn host(body: &Value) -> String {
    body["hostname"].as_str().expect("hostname").to_string()
}

/// `?expected_new_fingerprint=...`, encoded: base64 has a `+`.
fn expecting(fingerprint: &str) -> String {
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("expected_new_fingerprint", fingerprint)
        .finish();
    format!("?{query}")
}

async fn config(conn: &mut AsyncPgConnection, id: &str) -> Value {
    use vauban_web::schema::assets;
    assets::table
        .filter(assets::uuid.eq(Uuid::parse_str(id).expect("uuid")))
        .select(assets::connection_config)
        .first(conn)
        .await
        .expect("asset row")
}

/// The two anchors follow one set of rules.
const ANCHORS: [(&str, &str, &str); 2] = [
    ("ssh", "ssh-host-key", "ssh_host_key_fingerprint"),
    ("rdp", "rdp-server-cert", "rdp_server_cert_fingerprint"),
];

#[tokio::test]
#[serial]
async fn a_first_pin_needs_the_expected_fingerprint_and_is_repeatable() {
    let mut s = scene().await;
    for (asset_type, route, stored) in ANCHORS {
        let body = of_type(asset_type, json!({}));
        let target = host(&body);
        let fingerprint = mocks::present(&target, &target);
        let id = s.key.created(body).await;
        let path = format!("/{id}/{route}");

        let (status, answer) = s.key.post(&path).await;
        assert_eq!(status, 400, "{answer}");
        assert_eq!(mocks::proxy_contacts(&target), 0);

        let (status, answer) = s
            .key
            .post(&format!("{path}{}", expecting(&fingerprint)))
            .await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["fingerprint"], json!(fingerprint));
        assert_eq!(config(&mut s.conn, &id).await[stored], json!(fingerprint));
        assert_eq!(mocks::proxy_contacts(&target), 1);

        // Asked again, it is done already: the target is left alone.
        let (status, answer) = s
            .key
            .post(&format!("{path}{}", expecting(&fingerprint)))
            .await;
        assert_eq!((status, &answer["already_pinned"]), (200, &json!(true)));
        assert_eq!(mocks::proxy_contacts(&target), 1);
        let (_, answer) = s.key.get(&path).await;
        assert_eq!(answer["status"], "verified");
    }
}

/// The server that answers is not the one the caller was told about.
#[tokio::test]
#[serial]
async fn attack_spoofed_target_at_first_contact_is_rejected() {
    let mut s = scene().await;
    for (asset_type, route, stored) in ANCHORS {
        let body = of_type(asset_type, json!({}));
        mocks::present(&host(&body), "impostor");
        let real = mocks::identity("the real server").1;
        let id = s.key.created(body).await;
        // An admin key that names a fingerprint is held to it too.
        for api in [&s.key, &s.admin] {
            let (status, answer) = api
                .post(&format!("/{id}/{route}{}", expecting(&real)))
                .await;
            assert_eq!(status, 409, "{answer}");
            assert!(config(&mut s.conn, &id).await.get(stored).is_none());
        }
        // Without one, it pins what it finds, as it always did.
        let (status, answer) = s.admin.post(&format!("/{id}/{route}")).await;
        assert_eq!(status, 200, "{answer}");
    }
}

#[tokio::test]
#[serial]
async fn attack_replacing_a_pin_with_a_provision_key_is_rejected() {
    let mut s = scene().await;
    for (asset_type, route, _) in ANCHORS {
        let body = of_type(asset_type, json!({}));
        let target = host(&body);
        let first = mocks::present(&target, &format!("{target}-1"));
        let id = s.key.created(body).await;
        let path = format!("/{id}/{route}");
        assert_eq!(
            s.key.post(&format!("{path}{}", expecting(&first))).await.0,
            200
        );
        let second = mocks::present(&target, &format!("{target}-2"));
        let before = config(&mut s.conn, &id).await;
        let contacts = mocks::proxy_contacts(&target);
        let confirmed: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("confirm", "true")
            .append_pair("expected_old_fingerprint", &first)
            .append_pair("expected_new_fingerprint", &second)
            .finish();
        for query in [expecting(&second), format!("?{confirmed}")] {
            let (status, answer) = s.key.post(&format!("{path}{query}")).await;
            assert_eq!(status, 409, "{answer}");
        }
        assert_eq!(config(&mut s.conn, &id).await, before);
        assert_eq!(mocks::proxy_contacts(&target), contacts);
        // The rotation of an admin key works as before.
        let (status, answer) = s.admin.post(&format!("{path}?{confirmed}")).await;
        assert_eq!((status, &answer["success"]), (200, &json!(true)));
    }
}

/// The host name was wrong, and something answered there. The key
/// corrects the address and pins again, without anyone's help.
#[tokio::test]
#[serial]
async fn a_wrong_host_is_corrected_and_pinned_again() {
    let s = scene().await;
    let body = of_type(
        "ssh",
        json!({ "credentials": { "username": "ops", "key_source": "generated" } }),
    );
    let wrong = mocks::present(&host(&body), "wrong host");
    let right_host = format!("{}.contoso.com", unique_name("right"));
    let right = mocks::present(&right_host, "right host");
    let id = s.key.created(body).await;
    let path = format!("/{id}/ssh-host-key");
    assert_eq!(
        s.key.post(&format!("{path}{}", expecting(&wrong))).await.0,
        200
    );

    let (status, answer) = s.key.put(&id, json!({ "hostname": right_host })).await;
    assert_eq!(status, 400, "{answer}");
    let (status, answer) = s
        .key
        .put(
            &id,
            json!({ "hostname": right_host, "credentials": { "key_source": "generated" } }),
        )
        .await;
    assert_eq!(status, 200, "{answer}");
    // Nothing is offered to the new host until it is recognized.
    let (_, answer) = s.key.post(&format!("/{id}/test-connection")).await;
    assert_eq!(answer["code"], "no_pinned_identity");
    let (status, answer) = s.key.post(&format!("{path}{}", expecting(&right))).await;
    assert_eq!(status, 200, "{answer}");
    let (_, answer) = s.key.post(&format!("/{id}/test-connection")).await;
    assert_eq!(answer["success"], true, "{answer}");
}

/// A, B, then A again: the key may pin its own asset anew, but at no
/// step does a stored secret go anywhere.
#[tokio::test]
#[serial]
async fn attack_going_through_another_host_to_replace_a_pin_leaks_no_secret() {
    let mut s = scene().await;
    let body = of_type(
        "ssh",
        json!({ "credentials": { "username": "ops", "key_source": "generated" } }),
    );
    let a = host(&body);
    let id = s.key.created(body).await;
    let secret = config(&mut s.conn, &id).await["private_key"].clone();
    for hostname in ["evil.contoso.com", a.as_str()] {
        let (status, _) = s.key.put(&id, json!({ "hostname": hostname })).await;
        if hostname != a {
            assert_eq!(status, 400);
            let clear = json!({ "hostname": hostname, "credentials": { "clear": true } });
            assert_eq!(s.key.put(&id, clear).await.0, 200);
        }
        let now = config(&mut s.conn, &id).await;
        assert_ne!(now.get("private_key"), Some(&secret));
    }
}

#[tokio::test]
#[serial]
async fn the_ssh_test_reports_what_the_target_said() {
    let mut s = scene().await;
    for (user, code) in [
        ("ops", "ok"),
        (mocks::REFUSED_SSH_USER, "authentication_failed"),
    ] {
        let body = of_type(
            "ssh",
            json!({ "credentials": { "username": user, "key_source": "generated" } }),
        );
        let fingerprint = mocks::present(&host(&body), "target");
        let id = s.key.created(body).await;
        s.key
            .post(&format!("/{id}/ssh-host-key{}", expecting(&fingerprint)))
            .await;
        // An asset in a group can still be tested.
        join_group(&mut s.conn, &id).await;
        let (status, answer) = s.key.post(&format!("/{id}/test-connection")).await;
        assert_eq!(status, 200);
        assert_eq!(answer["code"], code, "{answer}");
        assert_eq!(answer["check"], "ssh_key");
        assert_eq!(answer["success"], json!(code == "ok"));
        assert_eq!(answer.as_object().map(|o| o.len()), Some(4), "{answer}");
    }
}

/// The target changed: the test says so and marks the asset, in a group
/// or not. The mark is a finding, not a change made by the key.
#[tokio::test]
#[serial]
async fn a_changed_target_marks_the_asset() {
    let mut s = scene().await;
    for (asset_type, route, code, flag) in [
        (
            "ssh",
            "ssh-host-key",
            "host_key_mismatch",
            "ssh_host_key_mismatch",
        ),
        (
            "rdp",
            "rdp-server-cert",
            "server_certificate_mismatch",
            "rdp_server_cert_mismatch",
        ),
    ] {
        let credentials = if asset_type == "ssh" {
            json!({ "credentials": { "key_source": "generated" } })
        } else {
            json!({})
        };
        let body = of_type(asset_type, credentials);
        let target = host(&body);
        let fingerprint = mocks::present(&target, "before");
        let id = s.key.created(body).await;
        s.key
            .post(&format!("/{id}/{route}{}", expecting(&fingerprint)))
            .await;
        let (_, answer) = s.key.post(&format!("/{id}/test-connection")).await;
        assert_eq!(answer["success"], true, "{answer}");
        join_group(&mut s.conn, &id).await;
        mocks::present(&target, "after");
        let (_, answer) = s.key.post(&format!("/{id}/test-connection")).await;
        assert_eq!(answer["code"], code, "{answer}");
        assert_eq!(config(&mut s.conn, &id).await[flag], json!(true));
        let (_, answer) = s.key.get(&format!("/{id}/{route}")).await;
        assert_eq!(answer["status"], "mismatch");
    }
}

#[tokio::test]
#[serial]
async fn what_has_no_test_says_so_and_contacts_no_one() {
    let mut s = scene().await;
    let spki = format!("SHA256:{}=", "A".repeat(43));
    for (body, code) in [
        (
            of_type("ssh", json!({ "credentials": { "password": "p" } })),
            "unsupported",
        ),
        (
            of_type("mcp", json!({ "port": 443, "mcp_tls_spki": spki })),
            "unsupported",
        ),
        (of_type("ssh", json!({})), "no_credentials"),
        (of_type("rdp", json!({})), "no_pinned_identity"),
    ] {
        let target = host(&body);
        mocks::present(&target, "x");
        let id = s.key.created(body).await;
        let (status, answer) = s.key.post(&format!("/{id}/test-connection")).await;
        assert_eq!((status, &answer["code"]), (200, &json!(code)), "{answer}");
        assert_eq!(answer["success"], false);
        assert_eq!(mocks::proxy_contacts(&target), 0);
    }
    // Nothing answers there.
    let id = s
        .key
        .created(of_type(
            "ssh",
            json!({ "credentials": { "key_source": "generated" } }),
        ))
        .await;
    let (key, _) = mocks::identity("silent");
    use vauban_web::models::asset::{ConfigPatch, patch_connection_config};
    patch_connection_config(
        &mut s.conn,
        Uuid::parse_str(&id).expect("uuid"),
        &ConfigPatch::new().set("ssh_host_key", key),
    )
    .await
    .expect("pin");
    let (_, answer) = s.key.post(&format!("/{id}/test-connection")).await;
    assert_eq!(answer["code"], "connection_failed", "{answer}");
}

/// The three routes, for both engine families. MariaDB is an asset of
/// type `mysql`. The SQL proxy is a stand-in: what is checked here is
/// the resolution it is given.
#[tokio::test]
#[serial]
async fn the_sql_test_goes_by_the_stored_route() {
    let mut s = scene().await;
    let gateway = s
        .key
        .created(of_type(
            "ssh",
            json!({ "credentials": { "username": "ops", "key_source": "generated" } }),
        ))
        .await;
    // Add the pin next to the key.
    use vauban_web::models::asset::{ConfigPatch, patch_connection_config};
    let (key, fingerprint) = mocks::identity("gateway");
    patch_connection_config(
        &mut s.conn,
        Uuid::parse_str(&gateway).expect("uuid"),
        &ConfigPatch::new()
            .set("ssh_host_key", key)
            .set("ssh_host_key_fingerprint", fingerprint),
    )
    .await
    .expect("pin");

    for engine in ["mysql", "postgres"] {
        for route in ["direct_tls", "ssh_tls", "ssh_loopback"] {
            let mut body = of_type(
                engine,
                json!({
                    "db_route_mode": route,
                    "db_role": "app",
                    "credentials": { "password": "p" },
                }),
            );
            if route != "ssh_loopback" {
                body["db_tls_server_name"] = json!("db01.contoso.com");
            } else {
                body["hostname"] = json!("127.0.0.1");
            }
            if route != "direct_tls" {
                body["db_gateway_asset_uuid"] = json!(gateway);
            }
            let id = s.key.created(body).await;
            let (status, answer) = s.key.post(&format!("/{id}/test-connection")).await;
            assert_eq!(status, 200);
            assert_eq!(answer["success"], true, "{engine} {route}: {answer}");
            assert_eq!(answer["check"], "sql_sign_in");
            let seen = db_proxy_log().into_iter().any(|m| {
                matches!(m, shared::messages::Message::DbProbe { resolution, .. }
                    if resolution.asset_uuid == id
                        && resolution.gateway.is_some() == (route != "direct_tls"))
            });
            assert!(seen, "{engine} {route}: the proxy was given the route");

            let (status, _) = s
                .key
                .put(&id, json!({ "db_role": DB_PROBE_REFUSED_ROLE }))
                .await;
            assert_eq!(status, 200);
            let (_, answer) = s.key.post(&format!("/{id}/test-connection")).await;
            assert_eq!(answer["code"], "my_engine_refused", "{answer}");
        }
    }
}

#[tokio::test]
#[serial]
async fn an_absent_service_is_a_503() {
    let s = scene().await;
    let id = s
        .key
        .created(of_type(
            "postgres",
            json!({
                "db_route_mode": "direct_tls",
                "db_tls_server_name": "db01.contoso.com",
                "db_role": "app",
            }),
        ))
        .await;
    let proxy = s.app.app_state.proxy_db.clone().expect("mock SQL proxy");
    proxy.set_ready(false);
    let (status, answer) = s.key.post(&format!("/{id}/test-connection")).await;
    proxy.set_ready(true);
    assert_eq!(status, 503, "{answer}");
}

async fn raw_test(s: &Scene, api: &AssetApi, id: &str) -> (u16, Option<u64>) {
    let response = s
        .app
        .server
        .post(&format!("/api/v1/assets/manage/{id}/test-connection"))
        .add_header(AUTHORIZATION, s.app.api_key_header(&api.key))
        .await;
    let wait = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    (response.status_code().as_u16(), wait)
}

/// Every test slot of the SQL proxy is taken: nothing was tested, so
/// the answer is not a result but a 429 that says when to come back. The
/// same asset is tested once a slot is free.
#[tokio::test]
#[serial]
async fn a_busy_sql_proxy_is_a_429_with_a_short_wait() {
    use vauban_web::services::connection_test::BUSY_RETRY_SECONDS;
    let s = scene().await;
    let id = s
        .key
        .created(of_type(
            "postgres",
            json!({
                "db_route_mode": "direct_tls",
                "db_tls_server_name": "db01.contoso.com",
                "db_role": DB_PROBE_BUSY_ROLE,
                "credentials": { "password": "p" },
            }),
        ))
        .await;
    for api in [&s.key, &s.admin] {
        assert_eq!(
            raw_test(&s, api, &id).await,
            (429, Some(BUSY_RETRY_SECONDS))
        );
    }
    let (status, answer) = s.key.post(&format!("/{id}/test-connection")).await;
    assert_eq!(status, 429);
    assert!(answer.get("success").is_none(), "no result: {answer}");
    let tests = mocks::audit_events(AuditEventType::AssetConnectionTested, &s.key.owner, 3).await;
    assert_eq!(tests.len(), 3);
    assert!(tests.iter().all(|e| e["outcome"] == "probe_busy"));

    // The role is not part of the destination: the password stays.
    assert_eq!(s.key.put(&id, json!({ "db_role": "app" })).await.0, 200);
    let (status, answer) = s.key.post(&format!("/{id}/test-connection")).await;
    assert_eq!((status, &answer["success"]), (200, &json!(true)));
}

#[tokio::test]
#[serial]
async fn attack_flooding_a_target_is_rejected_per_asset_and_per_key() {
    use vauban_web::services::connection_test::{
        CONTACTS_PER_KEY_PER_MINUTE, TESTS_PER_ASSET_PER_MINUTE,
    };
    assert_eq!(
        (CONTACTS_PER_KEY_PER_MINUTE, TESTS_PER_ASSET_PER_MINUTE),
        (30, 6)
    );
    let s = scene().await;
    let id = s.key.created(of_type("rdp", json!({}))).await;
    for n in 1..=TESTS_PER_ASSET_PER_MINUTE {
        assert_eq!(raw_test(&s, &s.key, &id).await.0, 200, "test {n}");
    }
    let (status, wait) = raw_test(&s, &s.key, &id).await;
    assert_eq!(status, 429);
    assert!(wait.is_some_and(|w| (1..=60).contains(&w)), "{wait:?}");
    // The asset is protected from every key.
    assert_eq!(raw_test(&s, &s.admin, &id).await.0, 429);

    // Seven requests of the key so far. An asset out of reach counts for
    // the key, so that guessing UUIDs is limited as well.
    let unknown = "00000000-0000-4000-8000-00000000beef";
    for _ in 7..CONTACTS_PER_KEY_PER_MINUTE {
        assert_eq!(raw_test(&s, &s.key, unknown).await.0, 404);
    }
    assert_eq!(raw_test(&s, &s.key, unknown).await.0, 429);
    let (status, answer) = s
        .key
        .post(&format!(
            "/{id}/rdp-server-cert{}",
            expecting("SHA256:whatever")
        ))
        .await;
    assert_eq!(status, 429, "pins count with the tests: {answer}");
    // Another key has its own count, and pins of an admin key none.
    assert_eq!(raw_test(&s, &s.other, unknown).await.0, 404);
}

#[tokio::test]
#[serial]
async fn pins_and_tests_are_audited_accepted_or_not() {
    let s = scene().await;
    let body = of_type("rdp", json!({}));
    let fingerprint = mocks::present(&host(&body), "audited");
    let id = s.key.created(body).await;
    let path = format!("/{id}/rdp-server-cert");
    s.key.post(&path).await;
    s.key
        .post(&format!("{path}{}", expecting("<b>not a fingerprint</b>")))
        .await;
    s.key
        .post(&format!("{path}{}", expecting(&fingerprint)))
        .await;
    s.key.post(&format!("/{id}/test-connection")).await;
    // An asset out of reach is not named, whatever is missing.
    for query in [String::new(), expecting(&fingerprint)] {
        assert_eq!(s.other.post(&format!("{path}{query}")).await.0, 404);
    }

    let pins = mocks::audit_events(AuditEventType::AssetAnchorPinned, &s.key.owner, 3).await;
    let outcomes: Vec<&str> = pins.iter().filter_map(|e| e["outcome"].as_str()).collect();
    assert_eq!(outcomes, ["refused", "refused", "pinned"]);
    for event in &pins {
        assert_eq!(event["asset"], json!(id));
        assert_eq!(event["api_key_id"], json!(s.key.key_uuid.to_string()));
        assert_eq!(event["anchor"], "rdp_server_cert");
        assert!(!event.to_string().contains("<b>"), "{event}");
    }
    assert_eq!(pins[2]["fingerprint"], json!(fingerprint));
    let tests = mocks::audit_events(AuditEventType::AssetConnectionTested, &s.key.owner, 1).await;
    assert_eq!(tests.len(), 1);
    assert_eq!(
        (&tests[0]["check"], &tests[0]["outcome"]),
        (&json!("rdp_certificate"), &json!("ok"))
    );
}

/// Pins at the same time, for a target that changes meanwhile: what is
/// stored is one identity, whole, that a caller expected.
#[tokio::test]
#[serial]
async fn battle_concurrent_first_pins_store_one_expected_identity() {
    let mut s = scene().await;
    let body = of_type("ssh", json!({}));
    let target = host(&body);
    let id = s.key.created(body).await;
    let seeds = ["one", "two"].map(|n| format!("{target}-{n}"));
    let expected = seeds.clone().map(|seed| mocks::identity(&seed).1);
    let pins = (0..16).map(|n| {
        let (key, id) = (s.key.clone(), id.clone());
        let (seed, expected) = (seeds[n % 2].clone(), expected[(n / 2) % 2].clone());
        let target = target.clone();
        async move {
            mocks::present(&target, &seed);
            key.post(&format!("/{id}/ssh-host-key{}", expecting(&expected)))
                .await
                .0
        }
    });
    let statuses = futures_util::future::join_all(pins).await;
    assert!(
        statuses.iter().all(|s| matches!(s, 200 | 409)),
        "{statuses:?}"
    );
    let stored = config(&mut s.conn, &id).await;
    if statuses.contains(&200) {
        let fingerprint = stored["ssh_host_key_fingerprint"].as_str().expect("pin");
        let seed = seeds
            .iter()
            .zip(&expected)
            .find(|(_, e)| *e == fingerprint)
            .map(|(seed, _)| seed)
            .expect("an identity a caller expected");
        assert_eq!(stored["ssh_host_key"], json!(mocks::identity(seed).0));
    } else {
        assert!(stored.get("ssh_host_key").is_none());
    }
}

/// The gateway of a SQL asset is not pinned anew by the key either.
#[tokio::test]
#[serial]
async fn attack_repinning_a_gateway_with_dependents_is_rejected() {
    let mut s = scene().await;
    let body = of_type("ssh", json!({}));
    let target = host(&body);
    let gateway = s.key.created(body).await;
    pin(&mut s.conn, &gateway).await;
    s.key
        .created(of_type(
            "postgres",
            json!({
                "hostname": "127.0.0.1",
                "db_route_mode": "ssh_loopback",
                "db_gateway_asset_uuid": gateway,
                "db_role": "app",
            }),
        ))
        .await;
    let fingerprint = mocks::present(&target, "evil");
    let (status, answer) = s
        .key
        .post(&format!(
            "/{gateway}/ssh-host-key{}",
            expecting(&fingerprint)
        ))
        .await;
    assert_eq!(status, 409, "{answer}");
    assert_eq!(mocks::proxy_contacts(&target), 0);
}

/// A gateway in use whose pin is already the expected one: the script
/// that made it can be run again.
#[tokio::test]
#[serial]
async fn pinning_a_gateway_in_use_again_is_done_already() {
    let mut s = scene().await;
    let gateway = s.key.created(of_type("ssh", json!({}))).await;
    pin(&mut s.conn, &gateway).await;
    s.key
        .created(of_type(
            "postgres",
            json!({
                "hostname": "127.0.0.1",
                "db_route_mode": "ssh_loopback",
                "db_gateway_asset_uuid": gateway,
                "db_role": "app",
            }),
        ))
        .await;
    let pinned = mocks::identity(&gateway).1;
    let (status, answer) = s
        .key
        .post(&format!("/{gateway}/ssh-host-key{}", expecting(&pinned)))
        .await;
    assert_eq!((status, &answer["already_pinned"]), (200, &json!(true)));
}

/// The asset is sent to another host while the first one is slow to
/// answer: what the first one presented is not pinned on the second.
#[tokio::test]
#[serial]
async fn attack_pin_of_a_former_address_is_rejected() {
    let mut s = scene().await;
    for (asset_type, route, stored) in ANCHORS {
        let body = of_type(asset_type, json!({}));
        let slow = format!("{}{}", mocks::SLOW_HOST_PREFIX, host(&body));
        let mut body = body;
        body["hostname"] = json!(slow);
        let fingerprint = mocks::present(&slow, "slow");
        let id = s.key.created(body).await;
        let path = format!("/{id}/{route}{}", expecting(&fingerprint));
        let ((status, answer), moved) = tokio::join!(s.key.post(&path), async {
            while mocks::proxy_contacts(&slow) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            s.key
                .put(&id, json!({ "hostname": "right.contoso.com" }))
                .await
                .0
        });
        assert_eq!(moved, 200);
        assert_eq!(status, 409, "{answer}");
        assert!(config(&mut s.conn, &id).await.get(stored).is_none());
    }
}

/// More requests than the pool has connections, to targets that do not
/// answer: the rest of the bastion still reaches its database.
#[tokio::test]
#[serial]
async fn attack_silent_targets_do_not_hold_the_database() {
    let s = scene().await;
    let mut body = of_type("ssh", json!({}));
    let slow = format!("{}{}", mocks::SLOW_HOST_PREFIX, host(&body));
    body["hostname"] = json!(slow);
    mocks::present(&slow, "silent");
    let id = s.key.created(body).await;
    let path = format!("/{id}/ssh-host-key{}", expecting("SHA256:other"));
    let flood = futures_util::future::join_all((0..24).map(|_| s.key.post(&path)));
    let ordinary = async {
        while mocks::proxy_contacts(&slow) < 24 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        s.app.db_pool.status()
    };
    let (answers, status) = tokio::join!(flood, ordinary);
    assert!(answers.iter().all(|(s, _)| *s == 409), "{answers:?}");
    assert!(status.available > 0, "{status:?}");
}
