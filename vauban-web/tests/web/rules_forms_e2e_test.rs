//! Rules and forms: dates, durations, lengths, messages and two people who
//! edit one thing at once, through the routes the product serves.

use axum::http::header::{self, COOKIE};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;
use vauban_web::models::api_key::ApiKeyScope;
use vauban_web::schema::{access_rules, secret_access_rules};

use crate::common::{TestApp, test_db};
use crate::fixtures::{
    TestUser, create_admin_user, create_real_api_key, create_simple_ssh_asset,
    create_test_access_rule, create_test_asset_group, create_test_secret_access_rule,
    create_test_secret_group, create_test_vauban_group, unique_name,
};

const PAGES: &[(&str, &str)] = &[
    (
        "access_rules",
        include_str!("../../src/handlers/web/access_rules.rs"),
    ),
    (
        "asset_groups",
        include_str!("../../src/handlers/web/asset_groups.rs"),
    ),
    ("assets", include_str!("../../src/handlers/web/assets.rs")),
    (
        "dashboard",
        include_str!("../../src/handlers/web/dashboard.rs"),
    ),
    ("groups", include_str!("../../src/handlers/web/groups.rs")),
    ("iacs", include_str!("../../src/handlers/web/iacs.rs")),
    (
        "manage_assets",
        include_str!("../../src/handlers/web/manage_assets.rs"),
    ),
    (
        "mcp_access",
        include_str!("../../src/handlers/web/mcp_access.rs"),
    ),
    ("mod", include_str!("../../src/handlers/web/mod.rs")),
    (
        "secret_access_rules",
        include_str!("../../src/handlers/web/secret_access_rules.rs"),
    ),
    (
        "secret_groups",
        include_str!("../../src/handlers/web/secret_groups.rs"),
    ),
    (
        "sessions",
        include_str!("../../src/handlers/web/sessions.rs"),
    ),
    ("users", include_str!("../../src/handlers/web/users.rs")),
    (
        "vault_secrets",
        include_str!("../../src/handlers/web/vault_secrets.rs"),
    ),
];

/// The flash cookie is cleared by any page, shown or not: a page that builds
/// its frame without the messages loses the one it was sent to show.
#[test]
fn every_page_shows_the_message_it_receives() {
    let mut mute = Vec::new();
    for (file, source) in PAGES {
        for built in source.split("BaseTemplate::new(").skip(1) {
            let chain = built.split(';').next().unwrap();
            if !chain.contains(".with_messages(") {
                mute.push(format!(
                    "{file}: {}",
                    chain.lines().take(2).collect::<String>()
                ));
            }
        }
    }
    assert!(
        mute.is_empty(),
        "pages without messages:\n{}",
        mute.join("\n")
    );
}

/// Every text field of a form says how long it may be.
#[test]
fn every_name_and_description_field_has_a_longest_length() {
    for (page, source) in [
        (
            "access create",
            include_str!("../../templates/assets/access_rule_create.html"),
        ),
        (
            "access edit",
            include_str!("../../templates/assets/access_rule_edit.html"),
        ),
        (
            "mcp",
            include_str!("../../templates/mcp/access_form_fields.html"),
        ),
        (
            "secret rule create",
            include_str!("../../templates/secrets/rule_create.html"),
        ),
        (
            "secret rule edit",
            include_str!("../../templates/secrets/rule_edit.html"),
        ),
        (
            "asset create",
            include_str!("../../templates/assets/asset_create.html"),
        ),
        (
            "asset edit",
            include_str!("../../templates/assets/asset_edit.html"),
        ),
        (
            "group create",
            include_str!("../../templates/accounts/group_create.html"),
        ),
        (
            "group edit",
            include_str!("../../templates/accounts/group_edit.html"),
        ),
        (
            "key",
            include_str!("../../templates/accounts/apikey_create_form.html"),
        ),
    ] {
        for field in ["name=\"name\"", "name=\"description\""] {
            // `[name="name"]` is a selector, not a field.
            let fields = source.match_indices(field);
            for (at, _) in fields.filter(|(at, _)| !source[..*at].ends_with('[')) {
                let tag = &source[at..(at + 260).min(source.len())];
                assert!(tag.contains("maxlength="), "{page}: {field}");
            }
        }
    }
}

struct Rules {
    app: &'static TestApp,
    admin: TestUser,
    csrf: String,
    user_group: Uuid,
    asset_group: Uuid,
}

impl Rules {
    async fn new(name: &str) -> Self {
        let app = TestApp::spawn().await;
        let mut conn = app.get_conn().await;
        test_db::cleanup(&mut conn).await;
        let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name(name)).await;
        let user_group = create_test_vauban_group(&mut conn, &unique_name(name)).await;
        let asset_group = create_test_asset_group(&mut conn, &unique_name("rf-ag")).await;
        Self {
            app,
            admin,
            csrf: app.generate_csrf_token(),
            user_group,
            asset_group,
        }
    }

    fn cookies(&self) -> String {
        format!(
            "access_token={}; __vauban_csrf={}; vbn_tz=Europe/Paris",
            self.admin.token, self.csrf
        )
    }

    async fn ids(&self) -> (String, String) {
        use vauban_web::schema::{asset_groups, vauban_groups};
        let mut conn = self.app.get_conn().await;
        let user: i32 = vauban_groups::table
            .filter(vauban_groups::uuid.eq(self.user_group))
            .select(vauban_groups::id)
            .first(&mut conn)
            .await
            .unwrap();
        let asset: i32 = asset_groups::table
            .filter(asset_groups::uuid.eq(self.asset_group))
            .select(asset_groups::id)
            .first(&mut conn)
            .await
            .unwrap();
        (user.to_string(), asset.to_string())
    }

    /// Post a form; where it leads, and the page found there.
    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> (String, String) {
        let mut form = vec![("csrf_token", self.csrf.as_str())];
        form.extend_from_slice(fields);
        let answer = self
            .app
            .server
            .post(path)
            .add_header(COOKIE, self.cookies())
            .form(&form)
            .await;
        assert_eq!(answer.status_code(), 303, "{path}: {}", answer.text());
        let to = answer
            .header(header::LOCATION)
            .to_str()
            .unwrap()
            .to_string();
        let flash = answer
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|c| c.to_str().ok()?.split(';').next().map(str::to_string))
            .collect::<Vec<_>>()
            .join("; ");
        let page = self
            .app
            .server
            .get(&to)
            .add_header(COOKIE, format!("{}; {flash}", self.cookies()))
            .await;
        assert_eq!(page.status_code(), 200, "{to}");
        (to, page.text())
    }

    async fn page(&self, path: &str) -> String {
        let answer = self
            .app
            .server
            .get(path)
            .add_header(COOKIE, self.cookies())
            .await;
        assert_eq!(answer.status_code(), 200, "{path}");
        answer.text()
    }
}

/// The value of the hidden field `version` of an edit page.
fn version_in(page: &str) -> String {
    let (_, rest) = page
        .split_once("name=\"version\" value=\"")
        .expect("the page carries its version");
    // `+` of the offset is escaped in an attribute.
    rest.split('"').next().unwrap().replace("&#43;", "+")
}

#[tokio::test]
#[serial]
async fn attack_dates_and_durations_without_sense_are_rejected_by_the_api() {
    let r = Rules::new("rf_api").await;
    let mut conn = r.app.get_conn().await;
    let (_, key) =
        create_real_api_key(&mut conn, r.admin.user.id, &[ApiKeyScope::Admin], None).await;
    let send = async |method: &str, path: &str, body: Value| {
        let request = match method {
            "post" => r.app.server.post(path),
            _ => r.app.server.put(path),
        };
        let answer = request
            .add_header(header::AUTHORIZATION, r.app.api_key_header(&key))
            .json(&body)
            .await;
        (answer.status_code().as_u16(), answer.text())
    };
    let rule = |more: Value| {
        let mut body = json!({
            "name": "rf", "user_group_uuid": r.user_group, "asset_group_uuid": r.asset_group,
            "allowed_protocols": ["ssh"],
        });
        body.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        body
    };
    let bad = [
        json!({"valid_from": "2099-01-02T00:00:00Z", "valid_until": "2099-01-01T00:00:00Z"}),
        json!({"valid_from": "2099-01-01T00:00:00Z", "valid_until": "2099-01-01T00:00:00Z"}),
        json!({"valid_until": "2001-01-01T00:00:00Z"}),
        json!({"max_session_duration": 0}),
        json!({"max_session_duration": -60}),
        json!({"name": "&".repeat(60)}),
        json!({"description": "d".repeat(2001)}),
    ];
    for more in bad {
        let (status, said) = send("post", "/api/v1/access-rules", rule(more.clone())).await;
        assert_eq!(status, 400, "{more}: {said}");
    }
    let (status, made) = send("post", "/api/v1/access-rules", rule(json!({}))).await;
    assert_eq!(status, 200, "{made}");
    let uuid = serde_json::from_str::<Value>(&made).unwrap()["uuid"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/api/v1/access-rules/{uuid}");
    for more in [
        json!({"valid_from": "2099-01-02T00:00:00Z", "valid_until": "2099-01-01T00:00:00Z"}),
        json!({"max_session_duration": 0}),
    ] {
        let (status, said) = send("put", &path, more.clone()).await;
        assert_eq!(status, 400, "{more}: {said}");
    }

    // What an older version let in does not keep the rule from being
    // switched off, and is not a way to write the same again.
    diesel::update(access_rules::table)
        .set((
            access_rules::max_session_duration.eq(0),
            access_rules::valid_from.eq(chrono::Utc::now()),
            access_rules::valid_until.eq(chrono::Utc::now() - chrono::Duration::days(1)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let (status, said) = send("put", &path, json!({"is_active": false})).await;
    assert_eq!(status, 200, "{said}");
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn e2e_a_refused_rule_comes_back_filled_with_its_reason() {
    let r = Rules::new("rf_back").await;
    let (user, asset) = r.ids().await;
    // 02:30 does not exist in Paris on the night the clocks go forward.
    for (field, value, said) in [
        (
            "valid_until",
            "2099-03-29T02:30",
            "exists in your time zone",
        ),
        ("valid_until", "2001-01-01T10:00", "already past"),
    ] {
        let (to, page) = r
            .post(
                "/assets/access",
                &[
                    ("name", "Nights & days"),
                    ("user_group_id", &user),
                    ("asset_group_id", &asset),
                    ("allowed_rdp", "true"),
                    (field, value),
                ],
            )
            .await;
        assert!(to.starts_with("/assets/access/new?draft=1"), "{to}");
        assert!(!to.contains(&r.csrf), "the token stays out of addresses");
        assert!(page.contains(said), "{value}: the reason is shown");
        assert!(page.contains(value), "the date typed is kept");
        assert!(page.contains("Nights &#38; days"), "the name is kept");
        let box_of = |name: &str| {
            let (_, rest) = page.split_once(&format!("name=\"{name}\"")).unwrap();
            rest.split('>').next().unwrap().contains("checked")
        };
        assert!(box_of("allowed_rdp") && !box_of("allowed_ssh"));
    }
    let mut conn = r.app.get_conn().await;
    let kept: i64 = access_rules::table
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(kept, 0, "nothing was saved");

    // A new form ticks no protocol by itself.
    let fresh = r.page("/assets/access/new").await;
    let (_, ssh) = fresh.split_once("name=\"allowed_ssh\"").unwrap();
    assert!(!ssh.split('>').next().unwrap().contains("checked"));
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn e2e_the_state_shown_follows_the_dates() {
    let r = Rules::new("rf_state").await;
    let mut conn = r.app.get_conn().await;
    let uuid = create_test_access_rule(&mut conn, &r.user_group, &r.asset_group, &["ssh"]).await;
    let (now, day) = (chrono::Utc::now(), chrono::Duration::days(1));
    for (from, until, on, state, counted) in [
        (None, None, true, "Active", 1),
        (Some(now + day), None, true, "Scheduled", 0),
        (None, Some(now - day), true, "Expired", 0),
        (None, None, false, "Inactive", 0),
    ] {
        diesel::update(access_rules::table)
            .set((
                access_rules::valid_from.eq(from),
                access_rules::valid_until.eq(until),
                access_rules::is_active.eq(on),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let detail = r.page(&format!("/assets/access/{uuid}")).await;
        assert!(detail.contains(&format!("{state}\n")), "detail: {state}");
        let lower = state.to_lowercase();
        let listed = r.page(&format!("/assets/access?status={lower}")).await;
        assert!(listed.contains(&uuid.to_string()), "list: {state}");
        let other = if state == "Active" {
            "expired"
        } else {
            "active"
        };
        let others = r.page(&format!("/assets/access?status={other}")).await;
        assert!(
            !others.contains(&uuid.to_string()),
            "{state} is not {other}"
        );
        let posture = vauban_web::services::dashboard::snapshot::active_rule_count(&mut conn).await;
        assert_eq!(posture, counted, "dashboard: {state}");
    }
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn attack_an_edit_over_a_version_not_shown_is_rejected() {
    let r = Rules::new("rf_held").await;
    let (user, asset) = r.ids().await;
    let mut conn = r.app.get_conn().await;
    let uuid = create_test_access_rule(&mut conn, &r.user_group, &r.asset_group, &["ssh"]).await;
    let edit = format!("/assets/access/{uuid}/edit");
    let old = version_in(&r.page(&edit).await);
    let save = async |version: &str, name: &str| {
        r.post(
            &edit,
            &[
                ("version", version),
                ("name", name),
                ("user_group_id", &user),
                ("asset_group_id", &asset),
                ("allowed_ssh", "true"),
            ],
        )
        .await
    };
    let (to, page) = save(&old, "first").await;
    assert_eq!(to, format!("/assets/access/{uuid}"), "{page}");
    let (to, page) = save(&old, "second").await;
    assert_eq!(to, edit);
    assert!(page.contains("changed since the page was loaded"));
    assert!(
        page.contains("value=\"first\""),
        "the page shows the rule as it is"
    );

    // The same for a rule of secrets.
    let (group, _) = create_test_secret_group(&mut conn, "rf").await;
    let asset_id: i32 = asset.parse().unwrap();
    let secret =
        create_test_secret_access_rule(&mut conn, &r.user_group, group, asset_id, true, None, None)
            .await;
    let edit = format!("/vault/secrets/access/{secret}/edit");
    let old = version_in(&r.page(&edit).await);
    let group = group.to_string();
    for (name, kept) in [("one", true), ("two", false)] {
        let (to, page) = r
            .post(
                &edit,
                &[
                    ("version", &old),
                    ("name", name),
                    ("user_group_id", &user),
                    ("secret_group_id", &group),
                    ("asset_group_id", &asset),
                ],
            )
            .await;
        assert_eq!(to == edit, !kept, "{name}: {to}");
        assert!(page.contains("one"));
    }
    let name: String = secret_access_rules::table
        .filter(secret_access_rules::uuid.eq(secret))
        .select(secret_access_rules::name)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(name, "one");
    test_db::cleanup(&mut conn).await;
}

/// Eight people save the version they all read: one of them wins, the seven
/// others are told.
#[tokio::test]
#[serial]
async fn battle_one_edit_of_a_version_wins() {
    let r = Rules::new("rf_battle").await;
    let mut conn = r.app.get_conn().await;
    let uuid = create_test_access_rule(&mut conn, &r.user_group, &r.asset_group, &["ssh"]).await;
    let client = &r.app.app_state.access_client;
    let info = client.get_access_rule(&uuid.to_string()).await.unwrap();
    let saves = (0..8).map(|n| {
        let data = shared::messages::AccessRuleData {
            name: format!("winner {n}"),
            description: None,
            user_group_id: info.user_group_id,
            asset_group_id: info.asset_group_id,
            allowed_protocols: vec!["ssh".into()],
            valid_from: None,
            valid_until: None,
            require_mfa: false,
            require_approval: false,
            max_session_duration: None,
            is_active: true,
            priority: 0,
            mcp_allowed_tools: None,
            mcp_hitl_tools: None,
            mcp_require_plan_tools: None,
            mcp_drift_iam: "suspend_group".into(),
        };
        let held = Some(info.updated_at.clone());
        let uuid = uuid.to_string();
        async move { client.update_access_rule(&uuid, data, None, held).await }
    });
    let done = futures_util::future::join_all(saves).await;
    let won: Vec<_> = done.iter().filter_map(|d| d.as_ref().ok()).collect();
    assert_eq!(won.len(), 1);
    assert!(
        done.iter()
            .filter_map(|d| d.as_ref().err())
            .all(|e| matches!(e, vauban_web::error::AppError::Conflict(_)))
    );
    let now = client.get_access_rule(&uuid.to_string()).await.unwrap();
    assert_eq!(now.name, won[0].name);
    test_db::cleanup(&mut conn).await;
}

/// The page of an asset pins the host key by itself: that does not make its
/// own save fail, and a change by somebody else does.
#[tokio::test]
#[serial]
async fn e2e_a_pin_taken_from_the_page_keeps_its_version() {
    use vauban_web::schema::assets;
    let r = Rules::new("rf_pin").await;
    let mut conn = r.app.get_conn().await;
    let id = create_simple_ssh_asset(&mut conn, "rf-pin", r.admin.user.id).await;
    let uuid: Uuid = assets::table
        .filter(assets::id.eq(id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let edit = format!("/assets/manage/{uuid}/edit");
    let before = version_in(&r.page(&edit).await);
    diesel::update(assets::table.filter(assets::id.eq(id)))
        .set((
            assets::connection_config.eq(json!({
                "ssh_host_key": "ssh-ed25519 AAAA",
                "ssh_host_key_fingerprint": "SHA256:x",
                "ssh_pubkey_pushed": true,
            })),
            assets::updated_at.eq(chrono::Utc::now()),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(version_in(&r.page(&edit).await), before);
    diesel::update(assets::table.filter(assets::id.eq(id)))
        .set(assets::hostname.eq("other.contoso.com"))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_ne!(version_in(&r.page(&edit).await), before);
    test_db::cleanup(&mut conn).await;
}

/// A rule that grants MCP beside other protocols cuts those too, in the
/// request that changes it.
#[test]
fn every_change_of_a_rule_looks_at_every_protocol() {
    let code = |source: &'static str| source.split("#[cfg(test)]\nmod tests").next().unwrap();
    let api = code(include_str!("../../src/handlers/api/access_rules.rs"));
    let web = code(include_str!("../../src/handlers/web/access_rules.rs"));
    let mcp = code(include_str!("../../src/handlers/web/mcp_access.rs"));
    for (page, source, times) in [("api", api, 3), ("web", web, 2), ("mcp", mcp, 2)] {
        let found = source
            .matches("mcp_recheck::notify_policy_changed(")
            .count();
        assert_eq!(found, times, "{page}");
    }
    assert!(!api.contains("} else {\n        crate::services::mcp_recheck"));
    // The deletion on the page goes through the change it announced.
    assert_eq!(web.matches("change.end_covered(").count(), 1);
}
