//! Tests of the SQL mandates, on the real database.
//!
//! Layers: every refusal of issuance and of transport resolution (unit),
//! what an answer may carry (invariants), concurrent issuances and
//! concurrent resolutions against the quota (battle), and the chain
//! from issuance to an authenticated transport (end to end). The two
//! clocks and the counter have their property tests in `mandate.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::db::DbPool;
use crate::schema::{
    access_rules, asset_asset_groups, asset_groups, proxy_sessions, user_groups, vauban_groups,
};
use chrono::Duration;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use shared::db_mandate::{format_secret, hash_secret};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(0);

const CLIENT_IP: &str = "192.0.2.10";
const OTHER_IP: &str = "192.0.2.77";
const HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKeyOfTheGatewayAssetForTest";

fn unique(prefix: &str) -> String {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros();
    format!("{prefix}_{ts}_{n}")
}

fn pool_sized(size: usize) -> DbPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgresql://vauban_test:vauban_test@localhost/vauban_test".to_string()
    });
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(&url);
    Pool::builder(manager).max_size(size).build().unwrap()
}

fn new_secret() -> (String, [u8; 32]) {
    let mut random = [0u8; 32];
    random[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    random[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let secret = format_secret(&random);
    let hash = hash_secret(&secret).unwrap().to_bytes();
    (secret, hash)
}

async fn insert_user(pool: &DbPool) -> (i32, Uuid) {
    let name = unique("dbu");
    let mut conn = pool.get().await.unwrap();
    diesel::insert_into(users::table)
        .values((
            users::username.eq(&name),
            users::email.eq(format!("{name}@contoso.com")),
            users::password_hash.eq("nologin"),
            users::is_superuser.eq(false),
            users::is_staff.eq(false),
            users::is_active.eq(true),
        ))
        .returning((users::id, users::uuid))
        .get_result(&mut conn)
        .await
        .unwrap()
}

/// An SSH asset in a state to be a gateway.
async fn insert_gateway(pool: &DbPool, config: serde_json::Value) -> i32 {
    let name = unique("dbgw");
    let mut conn = pool.get().await.unwrap();
    diesel::insert_into(assets::table)
        .values((
            assets::name.eq(&name),
            assets::hostname.eq(format!("{name}.contoso.com")),
            assets::port.eq(22i32),
            assets::asset_type.eq("ssh"),
            assets::status.eq("online"),
            assets::connection_config.eq(config),
            assets::connection_username.eq("tunnel"),
        ))
        .returning(assets::id)
        .get_result(&mut conn)
        .await
        .unwrap()
}

fn gateway_config() -> serde_json::Value {
    serde_json::json!({ "auth_type": "password", "password": "v1:c", "ssh_host_key": HOST_KEY })
}

/// A SQL asset of `engine`, direct or through `gateway`.
async fn insert_sql_asset(pool: &DbPool, engine: &str, gateway: Option<i32>) -> (i32, Uuid) {
    let name = unique("dba");
    let mut conn = pool.get().await.unwrap();
    diesel::insert_into(assets::table)
        .values((
            assets::name.eq(&name),
            assets::hostname.eq("db01.contoso.com"),
            assets::port.eq(5432i32),
            assets::asset_type.eq(engine),
            assets::status.eq("online"),
            assets::connection_config.eq(serde_json::json!({ "password": "v1:c" })),
            assets::connection_username.eq("app"),
            assets::db_route_mode.eq(if gateway.is_some() {
                "ssh_tls"
            } else {
                "direct_tls"
            }),
            assets::ssh_gateway_asset_id.eq(gateway),
            assets::db_tls_server_name.eq("db01.contoso.com"),
            assets::db_route_revision.eq(1),
        ))
        .returning((assets::id, assets::uuid))
        .get_result(&mut conn)
        .await
        .unwrap()
}

struct RuleSpec<'a> {
    protocols: &'a [&'a str],
    require_approval: bool,
    max_session_duration: Option<i32>,
}

impl Default for RuleSpec<'_> {
    fn default() -> Self {
        Self {
            protocols: &["postgres"],
            require_approval: false,
            max_session_duration: None,
        }
    }
}

async fn link_rule(pool: &DbPool, user_id: i32, asset_id: i32, spec: RuleSpec<'_>) -> i32 {
    let mut conn = pool.get().await.unwrap();
    let group_id: i32 = diesel::insert_into(vauban_groups::table)
        .values((
            vauban_groups::name.eq(unique("dbg")),
            vauban_groups::source.eq("local"),
        ))
        .returning(vauban_groups::id)
        .get_result(&mut conn)
        .await
        .unwrap();
    diesel::insert_into(user_groups::table)
        .values((
            user_groups::user_id.eq(user_id),
            user_groups::group_id.eq(group_id),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let ag_name = unique("dbag");
    let asset_group_id: i32 = diesel::insert_into(asset_groups::table)
        .values((
            asset_groups::name.eq(&ag_name),
            asset_groups::slug.eq(&ag_name),
            asset_groups::color.eq("#000000"),
            asset_groups::icon.eq("server"),
        ))
        .returning(asset_groups::id)
        .get_result(&mut conn)
        .await
        .unwrap();
    diesel::insert_into(asset_asset_groups::table)
        .values((
            asset_asset_groups::asset_id.eq(asset_id),
            asset_asset_groups::asset_group_id.eq(asset_group_id),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let protocols: Vec<Option<String>> = spec
        .protocols
        .iter()
        .map(|p| Some((*p).to_string()))
        .collect();
    diesel::insert_into(access_rules::table)
        .values((
            access_rules::name.eq(unique("dbrule")),
            access_rules::user_group_id.eq(group_id),
            access_rules::asset_group_id.eq(asset_group_id),
            access_rules::allowed_protocols.eq(protocols),
            access_rules::require_mfa.eq(false),
            access_rules::require_approval.eq(spec.require_approval),
            access_rules::max_session_duration.eq(spec.max_session_duration),
            access_rules::is_active.eq(true),
            access_rules::priority.eq(0),
        ))
        .returning(access_rules::id)
        .get_result(&mut conn)
        .await
        .unwrap()
}

async fn insert_approval(
    pool: &DbPool,
    user_id: i32,
    asset_id: i32,
    session_type: &str,
    expires_at: DateTime<Utc>,
    max_session_duration: Option<i32>,
) {
    let (approver_id, _) = insert_user(pool).await;
    let mut conn = pool.get().await.unwrap();
    let ip: IpNetwork = "192.0.2.10/32".parse().unwrap();
    diesel::insert_into(proxy_sessions::table)
        .values((
            proxy_sessions::uuid.eq(Uuid::new_v4()),
            proxy_sessions::user_id.eq(user_id),
            proxy_sessions::asset_id.eq(asset_id),
            proxy_sessions::credential_id.eq("local"),
            proxy_sessions::credential_username.eq("app"),
            proxy_sessions::session_type.eq(session_type),
            proxy_sessions::status.eq("approved"),
            proxy_sessions::client_ip.eq(ip),
            proxy_sessions::is_recorded.eq(true),
            proxy_sessions::bytes_sent.eq(0i64),
            proxy_sessions::bytes_received.eq(0i64),
            proxy_sessions::commands_count.eq(0i32),
            proxy_sessions::metadata.eq(serde_json::json!({})),
            proxy_sessions::justification.eq(Some("test")),
            proxy_sessions::approved_by_id.eq(Some(approver_id)),
            proxy_sessions::approved_at.eq(Some(Utc::now())),
            proxy_sessions::max_session_duration.eq(max_session_duration),
            proxy_sessions::expires_at.eq(Some(expires_at)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
}

/// A user, a PostgreSQL asset on a direct route, and a rule granting
/// `postgres`.
struct Scenario {
    pool: DbPool,
    user_id: i32,
    user_uuid: Uuid,
    asset_id: i32,
    asset_uuid: Uuid,
    rule_id: i32,
}

impl Scenario {
    async fn new() -> Self {
        Self::with(RuleSpec::default(), None).await
    }

    async fn with(spec: RuleSpec<'_>, gateway: Option<i32>) -> Self {
        let pool = pool_sized(2);
        Self::in_pool(pool, spec, gateway).await
    }

    async fn in_pool(pool: DbPool, spec: RuleSpec<'_>, gateway: Option<i32>) -> Self {
        let (user_id, user_uuid) = insert_user(&pool).await;
        let (asset_id, asset_uuid) = insert_sql_asset(&pool, "postgres", gateway).await;
        let rule_id = link_rule(&pool, user_id, asset_id, spec).await;
        Self {
            pool,
            user_id,
            user_uuid,
            asset_id,
            asset_uuid,
            rule_id,
        }
    }

    async fn issue_at(&self, hash: [u8; 32], now: DateTime<Utc>) -> AccessResponse {
        issue_for(
            &self.pool,
            self.user_uuid,
            self.asset_uuid,
            hash,
            "vbd_0a1b",
            CLIENT_IP,
            now,
        )
        .await
    }

    /// Issue a fresh mandate now; returns the hash and the mandate uuid.
    async fn issue(&self) -> ([u8; 32], Uuid) {
        let (_, hash) = new_secret();
        match self.issue_at(hash, Utc::now()).await {
            AccessResponse::DbMandateIssued { mandate_uuid, .. } => {
                (hash, Uuid::parse_str(&mandate_uuid).unwrap())
            }
            other => panic!("expected DbMandateIssued, got {other:?}"),
        }
    }

    async fn resolve_at(
        &self,
        hash: [u8; 32],
        peer: &str,
        now: DateTime<Utc>,
        quota: i64,
    ) -> Result<DbTransportResolution, &'static str> {
        let mut conn = self.pool.get().await.unwrap();
        resolve_transport(&mut conn, hash, peer, now, quota).await
    }

    async fn resolve(&self, hash: [u8; 32]) -> Result<DbTransportResolution, &'static str> {
        self.resolve_at(hash, CLIENT_IP, Utc::now(), DEFAULT_MAX_TRANSPORTS)
            .await
    }

    async fn sql(&self, statement: &str) {
        let mut conn = self.pool.get().await.unwrap();
        diesel::sql_query(statement)
            .execute(&mut conn)
            .await
            .unwrap();
    }

    async fn open_transports(&self, mandate: Uuid) -> i64 {
        let mut conn = self.pool.get().await.unwrap();
        db_transports::table
            .inner_join(db_mandates::table)
            .filter(db_mandates::uuid.eq(mandate))
            .filter(db_transports::closed_at.is_null())
            .count()
            .get_result(&mut conn)
            .await
            .unwrap()
    }
}

async fn issue_for(
    pool: &DbPool,
    user_uuid: Uuid,
    asset_uuid: Uuid,
    hash: [u8; 32],
    prefix: &str,
    client_ip: &str,
    now: DateTime<Utc>,
) -> AccessResponse {
    let mut conn = pool.get().await.unwrap();
    let user = user_uuid.to_string();
    let asset = asset_uuid.to_string();
    handle_issue(
        &mut conn,
        IssueParams {
            user_uuid: &user,
            asset_uuid: &asset,
            secret_hash: hash,
            secret_prefix: prefix,
            client_ip,
        },
        now,
        DEFAULT_MAX_MANDATE_MINUTES,
    )
    .await
}

fn assert_denied(resp: AccessResponse, expected: DbMandateDenial) {
    match resp {
        AccessResponse::DbMandateDenied { reason } => assert_eq!(reason, expected),
        other => panic!("expected DbMandateDenied({expected:?}), got {other:?}"),
    }
}

// ── issuance ──────────────────────────────────────────────────────

#[tokio::test]
async fn mandate_is_issued_for_the_engine_and_route_of_the_asset() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    let now = Utc::now();
    let AccessResponse::DbMandateIssued {
        mandate_uuid,
        window_ends_at,
    } = s.issue_at(hash, now).await
    else {
        panic!("expected an issued mandate");
    };
    assert_eq!(window_ends_at, (now + Duration::minutes(15)).timestamp());
    let mut conn = s.pool.get().await.unwrap();
    let row: (String, i32, String, String, String) = db_mandates::table
        .filter(db_mandates::uuid.eq(Uuid::parse_str(&mandate_uuid).unwrap()))
        .select((
            db_mandates::protocol,
            db_mandates::route_revision,
            db_mandates::secret_prefix,
            db_mandates::secret_hash,
            db_mandates::issued_from,
        ))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(row.0, "postgres");
    assert_eq!(row.1, 1);
    assert_eq!(row.2, "vbd_0a1b");
    assert_eq!(row.3, SecretHash::from_bytes(hash).to_hex());
    assert_eq!(row.4, "asset_list");
}

#[tokio::test]
async fn malformed_issuance_requests_are_refused() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    let now = Utc::now();
    let mut conn = s.pool.get().await.unwrap();
    let user = s.user_uuid.to_string();
    let asset = s.asset_uuid.to_string();
    for (u, a, prefix, ip) in [
        ("not-a-uuid", asset.as_str(), "vbd_0a1b", CLIENT_IP),
        (user.as_str(), "not-a-uuid", "vbd_0a1b", CLIENT_IP),
        (
            user.as_str(),
            asset.as_str(),
            "vbd_0a1b",
            "bastion.contoso.com",
        ),
        (user.as_str(), asset.as_str(), "vbd_0a1b", "192.0.2.10:22"),
        (user.as_str(), asset.as_str(), "vbd_0A1B", CLIENT_IP),
        (user.as_str(), asset.as_str(), "vbd_0a1", CLIENT_IP),
        (user.as_str(), asset.as_str(), "password", CLIENT_IP),
    ] {
        let resp = handle_issue(
            &mut conn,
            IssueParams {
                user_uuid: u,
                asset_uuid: a,
                secret_hash: hash,
                secret_prefix: prefix,
                client_ip: ip,
            },
            now,
            DEFAULT_MAX_MANDATE_MINUTES,
        )
        .await;
        assert_denied(resp, DbMandateDenial::BadRequest);
    }
}

/// A secret drawn for the SFTP family cannot be registered as a SQL
/// mandate: its prefix is refused before anything is read.
#[tokio::test]
async fn attack_sftp_secret_prefix_is_rejected_at_issuance() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    let resp = issue_for(
        &s.pool,
        s.user_uuid,
        s.asset_uuid,
        hash,
        "vbs_0a1b",
        CLIENT_IP,
        Utc::now(),
    )
    .await;
    assert_denied(resp, DbMandateDenial::BadRequest);
}

#[tokio::test]
async fn attack_mandate_for_asset_outside_rule_is_rejected() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    // An asset no rule covers, and an asset that does not exist: the
    // two read the same.
    let (_, outside) = insert_sql_asset(&s.pool, "postgres", None).await;
    for asset in [outside, Uuid::new_v4()] {
        let resp = issue_for(
            &s.pool,
            s.user_uuid,
            asset,
            hash,
            "vbd_0a1b",
            CLIENT_IP,
            Utc::now(),
        )
        .await;
        assert_denied(resp, DbMandateDenial::NotAllowed);
    }
    // A user that does not exist, and one that is disabled.
    let resp = issue_for(
        &s.pool,
        Uuid::new_v4(),
        s.asset_uuid,
        hash,
        "vbd_0a1b",
        CLIENT_IP,
        Utc::now(),
    )
    .await;
    assert_denied(resp, DbMandateDenial::NotAllowed);
    s.sql(&format!(
        "UPDATE users SET is_active = false WHERE id = {}",
        s.user_id
    ))
    .await;
    assert_denied(
        s.issue_at(hash, Utc::now()).await,
        DbMandateDenial::NotAllowed,
    );
}

/// A rule for one engine grants nothing on the other, and a rule for
/// `ssh` or `sftp` grants no SQL access at all.
#[tokio::test]
async fn attack_rule_of_another_protocol_does_not_grant_a_sql_mandate() {
    for protocols in [
        &["mysql"][..],
        &["ssh"][..],
        &["sftp"][..],
        &["ssh", "sftp", "rdp", "mysql"][..],
    ] {
        let s = Scenario::with(
            RuleSpec {
                protocols,
                ..RuleSpec::default()
            },
            None,
        )
        .await;
        let (_, hash) = new_secret();
        assert_denied(
            s.issue_at(hash, Utc::now()).await,
            DbMandateDenial::NotAllowed,
        );
    }
}

#[tokio::test]
async fn mandate_on_an_asset_that_is_not_sql_is_refused() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    let gateway = insert_gateway(&s.pool, gateway_config()).await;
    let mut conn = s.pool.get().await.unwrap();
    let ssh_uuid: Uuid = assets::table
        .filter(assets::id.eq(gateway))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    drop(conn);
    link_rule(
        &s.pool,
        s.user_id,
        gateway,
        RuleSpec {
            protocols: &["postgres", "ssh"],
            ..RuleSpec::default()
        },
    )
    .await;
    let resp = issue_for(
        &s.pool,
        s.user_uuid,
        ssh_uuid,
        hash,
        "vbd_0a1b",
        CLIENT_IP,
        Utc::now(),
    )
    .await;
    assert_denied(resp, DbMandateDenial::AssetNotSql);
}

/// A route whose gateway cannot be one is not a route to issue for:
/// no approved host key, a recorded mismatch, a soft-deleted gateway.
#[tokio::test]
async fn attack_mandate_through_an_unusable_gateway_is_rejected() {
    let pool = pool_sized(2);
    for (config, delete) in [
        (serde_json::json!({ "auth_type": "password" }), false),
        (
            serde_json::json!({ "ssh_host_key": HOST_KEY, "ssh_host_key_mismatch": true }),
            false,
        ),
        (gateway_config(), true),
    ] {
        let gateway = insert_gateway(&pool, config).await;
        let s = Scenario::in_pool(pool.clone(), RuleSpec::default(), Some(gateway)).await;
        if delete {
            s.sql(&format!(
                "UPDATE assets SET is_deleted = true, deleted_at = NOW(), connection_config = '{{}}' WHERE id = {gateway}"
            ))
            .await;
        }
        let (_, hash) = new_secret();
        assert_denied(
            s.issue_at(hash, Utc::now()).await,
            DbMandateDenial::RouteInvalid,
        );
    }
    // With a usable gateway the same route issues.
    let gateway = insert_gateway(&pool, gateway_config()).await;
    let s = Scenario::in_pool(pool, RuleSpec::default(), Some(gateway)).await;
    s.issue().await;
}

#[tokio::test]
async fn approval_of_the_same_engine_is_required_and_bounds_the_window() {
    let s = Scenario::with(
        RuleSpec {
            require_approval: true,
            ..RuleSpec::default()
        },
        None,
    )
    .await;
    let (_, hash) = new_secret();
    let now = Utc::now();
    assert_denied(
        s.issue_at(hash, now).await,
        DbMandateDenial::ApprovalRequired,
    );
    // An approval for MySQL, SSH or SFTP on the same asset opens no
    // PostgreSQL mandate.
    for other in ["mysql", "ssh", "sftp"] {
        insert_approval(
            &s.pool,
            s.user_id,
            s.asset_id,
            other,
            now + Duration::hours(1),
            None,
        )
        .await;
        assert_denied(
            s.issue_at(hash, now).await,
            DbMandateDenial::ApprovalRequired,
        );
    }
    // The approval of the engine: issued, and the window ends with it.
    let expiry = now + Duration::minutes(4);
    insert_approval(&s.pool, s.user_id, s.asset_id, "postgres", expiry, None).await;
    match s.issue_at(hash, now).await {
        AccessResponse::DbMandateIssued { window_ends_at, .. } => {
            assert_eq!(window_ends_at, expiry.timestamp());
        }
        other => panic!("expected an issued mandate, got {other:?}"),
    }
    // Once the approval is over there is no window to open.
    let (_, later_hash) = new_secret();
    assert_denied(
        s.issue_at(later_hash, now + Duration::minutes(5)).await,
        DbMandateDenial::ApprovalRequired,
    );
}

/// A new mandate replaces the previous secret, and leaves the
/// transports it already opened alone.
#[tokio::test]
async fn new_mandate_supersedes_the_secret_and_keeps_open_transports() {
    let s = Scenario::new().await;
    let (first_hash, first) = s.issue().await;
    s.resolve(first_hash)
        .await
        .expect("a transport on the first mandate");
    let (second_hash, second) = s.issue().await;

    let mut conn = s.pool.get().await.unwrap();
    let reason: Option<String> = db_mandates::table
        .filter(db_mandates::uuid.eq(first))
        .select(db_mandates::revoke_reason)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(reason.as_deref(), Some("superseded"));
    drop(conn);
    // The old secret opens nothing more; its transport is still open.
    assert_eq!(s.resolve(first_hash).await, Err("mandate revoked"));
    assert_eq!(s.open_transports(first).await, 1);
    s.resolve(second_hash).await.expect("the new secret works");
    assert_eq!(s.open_transports(second).await, 1);
}

// ── transport resolution ──────────────────────────────────────────

#[tokio::test]
async fn transport_is_resolved_and_names_no_destination() {
    let s = Scenario::with(
        RuleSpec {
            max_session_duration: Some(600),
            ..RuleSpec::default()
        },
        None,
    )
    .await;
    let (hash, mandate) = s.issue().await;
    let now = Utc::now();
    let r = s
        .resolve_at(hash, CLIENT_IP, now, 4)
        .await
        .expect("resolved");
    assert_eq!(r.mandate_uuid, mandate.to_string());
    assert_eq!(r.user_uuid, s.user_uuid.to_string());
    assert_eq!(r.asset_uuid, s.asset_uuid.to_string());
    assert_eq!(r.protocol, "postgres");
    assert_eq!(
        r.transport_deadline,
        Some((now + Duration::seconds(600)).timestamp())
    );
    // The row carries what the resolution says, and the mandate is
    // marked used.
    let mut conn = s.pool.get().await.unwrap();
    let row: (i32, i32, String, i32, Option<DateTime<Utc>>) = db_transports::table
        .filter(db_transports::uuid.eq(Uuid::parse_str(&r.transport_id).unwrap()))
        .select((
            db_transports::user_id,
            db_transports::asset_id,
            db_transports::protocol,
            db_transports::route_revision,
            db_transports::closed_at,
        ))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        (row.0, row.1, row.2.as_str(), row.3, row.4),
        (s.user_id, s.asset_id, "postgres", 1, None)
    );
    let used: Option<DateTime<Utc>> = db_mandates::table
        .filter(db_mandates::uuid.eq(mandate))
        .select(db_mandates::last_used_at)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(used.is_some());
}

/// The mandatory IPv4-mapped form of the issuance address is the same
/// client.
#[tokio::test]
async fn transport_from_the_mapped_form_of_the_address_is_accepted() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    s.resolve_at(hash, "::ffff:192.0.2.10", Utc::now(), 4)
        .await
        .expect("same address");
}

#[tokio::test]
async fn attack_transport_with_an_unknown_or_foreign_secret_is_rejected() {
    let s = Scenario::new().await;
    s.issue().await;
    let (_, unknown) = new_secret();
    assert_eq!(s.resolve(unknown).await, Err("unknown secret"));
    assert_eq!(s.resolve([0u8; 32]).await, Err("unknown secret"));
    // The hash of an SFTP secret names no SQL mandate, even with the
    // same random bytes as a live SQL secret.
    let random = [0x42u8; 32];
    let sql_hash = hash_secret(&format_secret(&random)).unwrap().to_bytes();
    match s.issue_at(sql_hash, Utc::now()).await {
        AccessResponse::DbMandateIssued { .. } => {}
        other => panic!("expected an issued mandate, got {other:?}"),
    }
    let sftp_secret = shared::sftp_mandate::format_secret(&random);
    let sftp_hash = shared::sftp_mandate::hash_secret(&sftp_secret)
        .unwrap()
        .to_bytes();
    assert_eq!(s.resolve(sftp_hash).await, Err("unknown secret"));
    s.sql(&format!(
        "DELETE FROM db_mandates WHERE user_id = {}",
        s.user_id
    ))
    .await;
}

#[tokio::test]
async fn attack_transport_from_another_address_is_rejected() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    assert_eq!(
        s.resolve_at(hash, OTHER_IP, Utc::now(), 4).await,
        Err("peer address differs from the issuance address")
    );
    assert_eq!(
        s.resolve_at(hash, "not an address", Utc::now(), 4).await,
        Err("peer address unreadable")
    );
}

#[tokio::test]
async fn attack_transport_after_the_window_or_after_revocation_is_rejected() {
    let s = Scenario::new().await;
    let (hash, mandate) = s.issue().await;
    let later = Utc::now() + Duration::minutes(16);
    assert_eq!(
        s.resolve_at(hash, CLIENT_IP, later, 4).await,
        Err("opening window closed")
    );
    let mut conn = s.pool.get().await.unwrap();
    let resp = handle_revoke(
        &mut conn,
        &mandate.to_string(),
        &s.user_uuid.to_string(),
        "owner",
        Utc::now(),
    )
    .await;
    assert!(matches!(
        resp,
        AccessResponse::DbMandateRevoked { revoked: true }
    ));
    drop(conn);
    assert_eq!(s.resolve(hash).await, Err("mandate revoked"));
}

/// What a mandate rested on is read again at each transport.
#[tokio::test]
async fn attack_transport_after_rights_or_route_changed_is_rejected() {
    // The rule no longer grants the engine.
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    s.sql(&format!(
        "UPDATE access_rules SET is_active = false WHERE id = {}",
        s.rule_id
    ))
    .await;
    assert_eq!(
        s.resolve(hash).await,
        Err("access rule no longer grants this engine")
    );

    // The owner is disabled.
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    s.sql(&format!(
        "UPDATE users SET is_active = false WHERE id = {}",
        s.user_id
    ))
    .await;
    assert_eq!(s.resolve(hash).await, Err("owner inactive"));

    // The route moved: the mandate was issued under revision 1.
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    s.sql(&format!(
        "UPDATE assets SET db_route_revision = 2 WHERE id = {}",
        s.asset_id
    ))
    .await;
    assert_eq!(
        s.resolve(hash).await,
        Err("route of the asset changed since the issuance")
    );

    // The asset is deleted.
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    s.sql(&format!(
        "UPDATE assets SET is_deleted = true, deleted_at = NOW(), connection_config = '{{}}' WHERE id = {}",
        s.asset_id
    ))
    .await;
    assert_eq!(s.resolve(hash).await, Err("asset unavailable"));

    // The gateway loses its approved key after the issuance.
    let pool = pool_sized(2);
    let gateway = insert_gateway(&pool, gateway_config()).await;
    let s = Scenario::in_pool(pool, RuleSpec::default(), Some(gateway)).await;
    let (hash, _) = s.issue().await;
    s.sql(&format!(
        "UPDATE assets SET connection_config = connection_config || '{{\"ssh_host_key_mismatch\": true}}' WHERE id = {gateway}"
    ))
    .await;
    assert_eq!(
        s.resolve(hash).await,
        Err("route of the asset cannot be used")
    );
}

#[tokio::test]
async fn transport_deadline_is_bounded_by_the_approval() {
    let s = Scenario::with(
        RuleSpec {
            require_approval: true,
            max_session_duration: Some(7200),
            ..RuleSpec::default()
        },
        None,
    )
    .await;
    let now = Utc::now();
    let expiry = now + Duration::minutes(10);
    insert_approval(&s.pool, s.user_id, s.asset_id, "postgres", expiry, None).await;
    let (_, hash) = new_secret();
    assert!(matches!(
        s.issue_at(hash, now).await,
        AccessResponse::DbMandateIssued { .. }
    ));
    let r = s
        .resolve_at(hash, CLIENT_IP, now, 4)
        .await
        .expect("resolved");
    assert_eq!(r.transport_deadline, Some(expiry.timestamp()));
}

/// The quota counts open transports: a closed one frees its place.
#[tokio::test]
async fn attack_transport_beyond_the_quota_of_a_mandate_is_rejected() {
    let s = Scenario::new().await;
    let (hash, mandate) = s.issue().await;
    let now = Utc::now();
    let first = s.resolve_at(hash, CLIENT_IP, now, 2).await.expect("first");
    s.resolve_at(hash, CLIENT_IP, now, 2).await.expect("second");
    assert_eq!(
        s.resolve_at(hash, CLIENT_IP, now, 2).await,
        Err("mandate revoked meanwhile, or transport quota reached")
    );
    assert_eq!(s.open_transports(mandate).await, 2);
    s.sql(&format!(
        "UPDATE db_transports SET closed_at = NOW() + interval '1 second', close_cause = 'client_closed' WHERE uuid = '{}'",
        first.transport_id
    ))
    .await;
    s.resolve_at(hash, CLIENT_IP, now, 2)
        .await
        .expect("a place was freed");
    // A quota outside its bounds is held inside them.
    assert!(
        s.resolve_at(hash, CLIENT_IP, now, 0).await.is_err(),
        "0 is read as 1"
    );
}

// ── revocation and address list ───────────────────────────────────

#[tokio::test]
async fn revocation_needs_a_requestable_reason_and_an_active_person() {
    let s = Scenario::new().await;
    let (_, mandate) = s.issue().await;
    let mut conn = s.pool.get().await.unwrap();
    let m = mandate.to_string();
    let owner = s.user_uuid.to_string();
    let revoked =
        |r: AccessResponse| matches!(r, AccessResponse::DbMandateRevoked { revoked: true });
    for reason in ["superseded", "", "Owner", "because"] {
        assert!(
            !revoked(handle_revoke(&mut conn, &m, &owner, reason, Utc::now()).await),
            "{reason}"
        );
    }
    assert!(!revoked(
        handle_revoke(&mut conn, "not-a-uuid", &owner, "owner", Utc::now()).await
    ));
    assert!(!revoked(
        handle_revoke(
            &mut conn,
            &m,
            &Uuid::new_v4().to_string(),
            "owner",
            Utc::now()
        )
        .await
    ));
    // A revocation by policy needs no account.
    assert!(revoked(
        handle_revoke(
            &mut conn,
            &m,
            &Uuid::new_v4().to_string(),
            "policy",
            Utc::now()
        )
        .await
    ));
    // Once revoked, a second revocation changes nothing.
    assert!(!revoked(
        handle_revoke(&mut conn, &m, &owner, "owner", Utc::now()).await
    ));
    let row: (Option<String>, Option<i32>) = db_mandates::table
        .filter(db_mandates::uuid.eq(mandate))
        .select((db_mandates::revoke_reason, db_mandates::revoked_by_id))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(row, (Some("policy".to_string()), None));
}

/// A replaced mandate still holds transports: it can be revoked, and
/// the reason then says so.
#[tokio::test]
async fn superseded_mandate_can_still_be_revoked() {
    let s = Scenario::new().await;
    let (first_hash, first) = s.issue().await;
    s.resolve(first_hash).await.expect("transport");
    s.issue().await;
    let mut conn = s.pool.get().await.unwrap();
    let resp = handle_revoke(
        &mut conn,
        &first.to_string(),
        &s.user_uuid.to_string(),
        "supervisor",
        Utc::now(),
    )
    .await;
    assert!(matches!(
        resp,
        AccessResponse::DbMandateRevoked { revoked: true }
    ));
    let row: (Option<String>, Option<i32>) = db_mandates::table
        .filter(db_mandates::uuid.eq(first))
        .select((db_mandates::revoke_reason, db_mandates::revoked_by_id))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(row, (Some("supervisor".to_string()), Some(s.user_id)));
}

#[tokio::test]
async fn address_list_holds_live_mandates_and_no_hash() {
    let s = Scenario::new().await;
    let (hash, live) = s.issue().await;
    let other = Scenario::in_pool(s.pool.clone(), RuleSpec::default(), None).await;
    let (_, revoked) = other.issue().await;
    let mut conn = s.pool.get().await.unwrap();
    handle_revoke(
        &mut conn,
        &revoked.to_string(),
        &other.user_uuid.to_string(),
        "owner",
        Utc::now(),
    )
    .await;
    let AccessResponse::DbMandateAddresses { entries } =
        handle_list_addresses(&mut conn, Utc::now()).await
    else {
        panic!("expected the address list");
    };
    let mine: Vec<_> = entries
        .iter()
        .filter(|e| e.mandate_uuid == live.to_string())
        .collect();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].ip, CLIENT_IP);
    assert!(
        !entries
            .iter()
            .any(|e| e.mandate_uuid == revoked.to_string())
    );
    let text = format!("{entries:?}");
    assert!(
        !text.contains(&SecretHash::from_bytes(hash).to_hex()),
        "no hash leaves the service"
    );
    // After the window nothing is listed for it.
    let AccessResponse::DbMandateAddresses { entries } =
        handle_list_addresses(&mut conn, Utc::now() + Duration::minutes(16)).await
    else {
        panic!("expected the address list");
    };
    assert!(!entries.iter().any(|e| e.mandate_uuid == live.to_string()));
}

/// Pure: what makes a gateway usable.
#[test]
fn gateway_usability_is_decided_on_the_row() {
    let ok = gateway_config();
    assert!(gateway_is_usable("ssh", false, &ok));
    assert!(!gateway_is_usable("rdp", false, &ok));
    assert!(!gateway_is_usable("postgres", false, &ok));
    assert!(!gateway_is_usable("ssh", true, &ok));
    assert!(!gateway_is_usable("ssh", false, &serde_json::json!({})));
    assert!(!gateway_is_usable(
        "ssh",
        false,
        &serde_json::json!({ "ssh_host_key": "  " })
    ));
    assert!(!gateway_is_usable(
        "ssh",
        false,
        &serde_json::json!({ "ssh_host_key": HOST_KEY, "ssh_host_key_mismatch": true })
    ));
}

// ── battle ────────────────────────────────────────────────────────

/// Eight clients present the same secret at once against a quota of
/// two: exactly two transports exist afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_concurrent_resolutions_never_exceed_the_quota() {
    let pool = pool_sized(10);
    let s = Scenario::in_pool(pool.clone(), RuleSpec::default(), None).await;
    let (hash, mandate) = s.issue().await;
    let now = Utc::now();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            let mut conn = pool.get().await.unwrap();
            resolve_transport(&mut conn, hash, CLIENT_IP, now, 2)
                .await
                .is_ok()
        }));
    }
    let mut accepted = 0;
    for task in tasks {
        if task.await.unwrap() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 2, "the quota decides, not the timing");
    assert_eq!(s.open_transports(mandate).await, 2);
}

/// Six issuances at once for one user and one asset: one live mandate
/// is left, the others are superseded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_concurrent_issuances_leave_one_live_mandate() {
    let pool = pool_sized(10);
    let s = Scenario::in_pool(pool.clone(), RuleSpec::default(), None).await;
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let pool = pool.clone();
        let (user, asset) = (s.user_uuid, s.asset_uuid);
        tasks.push(tokio::spawn(async move {
            let (_, hash) = new_secret();
            issue_for(&pool, user, asset, hash, "vbd_0a1b", CLIENT_IP, Utc::now()).await
        }));
    }
    for task in tasks {
        assert!(matches!(
            task.await.unwrap(),
            AccessResponse::DbMandateIssued { .. }
        ));
    }
    let mut conn = pool.get().await.unwrap();
    let live: i64 = db_mandates::table
        .filter(db_mandates::user_id.eq(s.user_id))
        .filter(db_mandates::revoked_at.is_null())
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    let all: i64 = db_mandates::table
        .filter(db_mandates::user_id.eq(s.user_id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!((live, all), (1, 6));
}

/// A revocation and a resolution race: afterwards either the mandate
/// is revoked and holds no transport opened after it, or the
/// transport exists and was opened on a live mandate. Never a
/// transport inserted on a mandate already seen revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_revocation_against_resolution() {
    let pool = pool_sized(10);
    for _ in 0..8 {
        let s = Scenario::in_pool(pool.clone(), RuleSpec::default(), None).await;
        let (hash, mandate) = s.issue().await;
        let now = Utc::now();
        let p1 = pool.clone();
        let resolve = tokio::spawn(async move {
            let mut conn = p1.get().await.unwrap();
            resolve_transport(&mut conn, hash, CLIENT_IP, now, 4)
                .await
                .is_ok()
        });
        let p2 = pool.clone();
        let owner = s.user_uuid.to_string();
        let revoke = tokio::spawn(async move {
            let mut conn = p2.get().await.unwrap();
            handle_revoke(&mut conn, &mandate.to_string(), &owner, "owner", Utc::now()).await
        });
        let resolved = resolve.await.unwrap();
        assert!(matches!(
            revoke.await.unwrap(),
            AccessResponse::DbMandateRevoked { revoked: true }
        ));
        let mut conn = pool.get().await.unwrap();
        let late: i64 = db_transports::table
            .inner_join(db_mandates::table)
            .filter(db_mandates::uuid.eq(mandate))
            .filter(db_transports::opened_at.gt(db_mandates::revoked_at.assume_not_null()))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(late, 0);
        assert_eq!(s.open_transports(mandate).await, i64::from(resolved));
        // Once revoked, nothing more opens.
        drop(conn);
        assert_eq!(s.resolve(hash).await, Err("mandate revoked"));
    }
}
