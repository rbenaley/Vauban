//! Tests of the SQL mandates, on the real database.
//!
//! Layers: every refusal of issuance, of transport resolution and of
//! channel authorization (unit),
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
    serde_json::json!({ "auth_type": "password", "password": "v1:ssh",
        "gateway_password": "v1:c", "ssh_host_key": HOST_KEY })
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

/// A proxy that starts closes every open transport of the table. The tests of
/// that run alone; the others, which open transports, run together.
static OPEN_TRANSPORTS: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

enum Transports {
    Shared(#[allow(dead_code)] tokio::sync::RwLockReadGuard<'static, ()>),
    Alone(#[allow(dead_code)] tokio::sync::RwLockWriteGuard<'static, ()>),
}

/// A user, a PostgreSQL asset on a direct route, and a rule granting
/// `postgres`.
struct Scenario {
    /// Held for the whole test, see [`OPEN_TRANSPORTS`].
    _transports: Transports,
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

    /// The only test that touches transports while it runs.
    async fn alone() -> Self {
        // Never in the queue of the lock: a test that has one scenario and asks
        // for a second would wait behind this one, which waits for it.
        let alone = loop {
            if let Ok(alone) = OPEN_TRANSPORTS.try_write() {
                break Transports::Alone(alone);
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        Self::holding(alone, pool_sized(2), RuleSpec::default(), None).await
    }

    async fn with(spec: RuleSpec<'_>, gateway: Option<i32>) -> Self {
        let pool = pool_sized(2);
        Self::in_pool(pool, spec, gateway).await
    }

    async fn in_pool(pool: DbPool, spec: RuleSpec<'_>, gateway: Option<i32>) -> Self {
        let shared = Transports::Shared(OPEN_TRANSPORTS.read().await);
        Self::holding(shared, pool, spec, gateway).await
    }

    async fn holding(
        transports: Transports,
        pool: DbPool,
        spec: RuleSpec<'_>,
        gateway: Option<i32>,
    ) -> Self {
        let (user_id, user_uuid) = insert_user(&pool).await;
        let (asset_id, asset_uuid) = insert_sql_asset(&pool, "postgres", gateway).await;
        let rule_id = link_rule(&pool, user_id, asset_id, spec).await;
        Self {
            _transports: transports,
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

// ── channel authorization ─────────────────────────────────────────

use shared::session_token::{TokenVerifyingKey, Verifier};

/// (type, status, deadline, mandate id, transport id) of a session row.
type SessionDbRow = (
    String,
    String,
    Option<DateTime<Utc>>,
    Option<i32>,
    Option<i32>,
);

fn token_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl Scenario {
    /// A mandate and one transport opened with it.
    async fn open_transport(&self) -> (Uuid, String) {
        let (hash, mandate) = self.issue().await;
        let transport = self.resolve(hash).await.expect("transport");
        (mandate, transport.transport_id)
    }

    async fn authorize_at(
        &self,
        key: &TokenIssuerKey,
        transport_id: &str,
        now: DateTime<Utc>,
        quota: i64,
    ) -> Result<DbChannelResolution, &'static str> {
        let mut conn = self.pool.get().await.unwrap();
        authorize_channel(&mut conn, key, transport_id, now, quota).await
    }

    async fn authorize(
        &self,
        key: &TokenIssuerKey,
        transport_id: &str,
    ) -> Result<DbChannelResolution, &'static str> {
        self.authorize_at(key, transport_id, Utc::now(), DEFAULT_MAX_CHANNELS)
            .await
    }

    /// (type, status, has a deadline, names the mandate, names the
    /// transport) of the SQL sessions of the user.
    async fn sessions(&self) -> Vec<(String, String, bool, bool, bool)> {
        let mut conn = self.pool.get().await.unwrap();
        let rows: Vec<SessionDbRow> = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(self.user_id))
            .filter(proxy_sessions::status.ne("approved"))
            .order(proxy_sessions::id.asc())
            .select((
                proxy_sessions::session_type,
                proxy_sessions::status,
                proxy_sessions::expires_at,
                proxy_sessions::db_mandate_id,
                proxy_sessions::db_transport_id,
            ))
            .load(&mut conn)
            .await
            .unwrap();
        rows.into_iter()
            .map(|(t, s, e, m, tr)| (t, s, e.is_some(), m.is_some(), tr.is_some()))
            .collect()
    }
}

fn key() -> (TokenIssuerKey, TokenVerifyingKey) {
    let issuer = TokenIssuerKey::generate().expect("random");
    let verifying = issuer.verifying_key();
    (issuer, verifying)
}

/// A channel on a direct route: the endpoint the supervisor connects
/// to is the SQL server, the credential is a ciphertext, and the
/// token is signed for the SQL proxy and for that endpoint.
#[tokio::test]
async fn channel_on_a_direct_route_is_authorized_for_the_sql_server() {
    let s = Scenario::new().await;
    let (issuer, verifying) = key();
    let (mandate, transport) = s.open_transport().await;
    let r = s.authorize(&issuer, &transport).await.expect("authorized");

    assert!(r.is_consistent());
    assert_eq!(r.mandate_uuid, mandate.to_string());
    assert_eq!(r.transport_id, transport);
    assert_eq!(r.user_uuid, s.user_uuid.to_string());
    assert_eq!(r.asset_uuid, s.asset_uuid.to_string());
    assert_eq!(r.protocol, "postgres");
    assert_eq!(r.route_mode, DbRouteMode::DirectTls);
    assert_eq!(r.route_revision, 1);
    assert_eq!(
        (r.broker_host.as_str(), r.broker_port),
        ("db01.contoso.com", 5432)
    );
    assert_eq!(
        (r.sql_host.as_str(), r.sql_port),
        ("db01.contoso.com", 5432)
    );
    assert_eq!(r.tls_server_name.as_deref(), Some("db01.contoso.com"));
    assert_eq!(r.sql_role, "app");
    assert_eq!(r.sql_password_ciphertext.as_deref(), Some("v1:c"));
    assert!(r.gateway.is_none());
    assert!(r.session_deadline.is_none(), "the rule sets no duration");

    // The token: for the SQL proxy, this session, this endpoint, and
    // no gateway. The supervisor and the proxy each check their part.
    let token = SessionToken::from_bytes(&r.session_token).expect("token");
    assert_eq!(
        token.target_service,
        Service::ProxyDb.as_token_discriminant()
    );
    assert_eq!(token.gateway_asset_uuid, "");
    assert_eq!(token.route_revision, 1);
    SessionToken::verify_bytes(
        &r.session_token,
        &verifying,
        token_now(),
        &Verifier::Supervisor {
            host: "db01.contoso.com".into(),
            port: 5432,
            target_service: Service::ProxyDb.as_token_discriminant(),
            session_id: r.session_id.clone(),
        },
    )
    .expect("the supervisor accepts it for that endpoint");
    // Not for another endpoint, and not for another service.
    for (host, port, service) in [
        ("db02.contoso.com", 5432, Service::ProxyDb),
        ("db01.contoso.com", 5433, Service::ProxyDb),
        ("db01.contoso.com", 5432, Service::ProxySsh),
    ] {
        assert!(
            SessionToken::verify_bytes(
                &r.session_token,
                &verifying,
                token_now(),
                &Verifier::Supervisor {
                    host: host.into(),
                    port,
                    target_service: service.as_token_discriminant(),
                    session_id: r.session_id.clone(),
                },
            )
            .is_err(),
            "{host}:{port} {service:?}"
        );
    }

    // The session row: a SQL session of the engine, linked to both.
    assert_eq!(
        s.sessions().await,
        vec![(
            "postgres".to_string(),
            "connecting".to_string(),
            false,
            true,
            true
        )]
    );
    // Nothing clear in the debug form.
    let debug = format!("{r:?}");
    assert!(!debug.contains("v1:c"));
}

/// Through a gateway the supervisor connects to the gateway, the SQL
/// destination is carried apart, and the token names the gateway.
#[tokio::test]
async fn channel_through_a_gateway_is_authorized_for_the_gateway_endpoint() {
    let pool = pool_sized(2);
    let gateway_id = insert_gateway(&pool, gateway_config()).await;
    let s = Scenario::in_pool(pool, RuleSpec::default(), Some(gateway_id)).await;
    let (issuer, verifying) = key();
    let (_, transport) = s.open_transport().await;
    let r = s.authorize(&issuer, &transport).await.expect("authorized");

    assert!(r.is_consistent());
    assert_eq!(r.route_mode, DbRouteMode::SshTls);
    let gateway = r.gateway.clone().expect("gateway access");
    assert_eq!(gateway.username, "tunnel");
    assert_eq!(gateway.auth_type, "password");
    assert_eq!(gateway.password_ciphertext.as_deref(), Some("v1:c"));
    assert_eq!(gateway.expected_host_key, HOST_KEY);
    assert!(r.broker_host.ends_with(".contoso.com"));
    assert_ne!(r.broker_host, r.sql_host, "the broker goes to the gateway");
    assert_eq!(r.broker_port, 22);
    assert_eq!(
        (r.sql_host.as_str(), r.sql_port),
        ("db01.contoso.com", 5432)
    );

    let token = SessionToken::from_bytes(&r.session_token).expect("token");
    assert_eq!(token.gateway_asset_uuid, gateway.asset_uuid);
    assert_eq!(token.host, r.broker_host);
    SessionToken::verify_bytes(
        &r.session_token,
        &verifying,
        token_now(),
        &Verifier::Supervisor {
            host: r.broker_host.clone(),
            port: 22,
            target_service: Service::ProxyDb.as_token_discriminant(),
            session_id: r.session_id.clone(),
        },
    )
    .expect("the supervisor accepts it for the gateway");
    // The token does not open the SQL server directly.
    assert!(
        SessionToken::verify_bytes(
            &r.session_token,
            &verifying,
            token_now(),
            &Verifier::Supervisor {
                host: r.sql_host.clone(),
                port: r.sql_port,
                target_service: Service::ProxyDb.as_token_discriminant(),
                session_id: r.session_id.clone(),
            },
        )
        .is_err()
    );
}

#[tokio::test]
async fn attack_channel_on_an_unknown_or_closed_transport_is_rejected() {
    let s = Scenario::new().await;
    let (issuer, _) = key();
    for bogus in ["", "not-a-uuid", &Uuid::new_v4().to_string()] {
        assert!(s.authorize(&issuer, bogus).await.is_err(), "{bogus:?}");
    }
    let (_, transport) = s.open_transport().await;
    s.sql(&format!(
        "UPDATE db_transports SET closed_at = now(), close_cause = 'client' WHERE uuid = '{transport}'"
    ))
    .await;
    assert_eq!(
        s.authorize(&issuer, &transport).await.unwrap_err(),
        "transport closed"
    );
    assert!(s.sessions().await.is_empty(), "no session row was written");
}

/// The window of the mandate bounds new transports, not the channels
/// of an open one. A revocation ends both; a replacement does not.
#[tokio::test]
async fn channel_outlives_the_window_and_a_replacement_but_not_a_revocation() {
    let s = Scenario::new().await;
    let (issuer, _) = key();
    let (mandate, transport) = s.open_transport().await;

    // The window closed an hour ago.
    s.sql(&format!(
        "UPDATE db_mandates SET issued_at = now() - interval '2 hours', \
         window_ends_at = now() - interval '1 hour' WHERE uuid = '{mandate}'"
    ))
    .await;
    assert!(
        s.authorize(&issuer, &transport).await.is_ok(),
        "window closed"
    );

    // A newer mandate replaces the secret: the transport goes on.
    let _ = s.issue().await;
    assert!(s.authorize(&issuer, &transport).await.is_ok(), "replaced");

    // An explicit revocation ends it.
    let mut conn = s.pool.get().await.unwrap();
    let revoked = handle_revoke(
        &mut conn,
        &mandate.to_string(),
        &s.user_uuid.to_string(),
        "owner",
        Utc::now(),
    )
    .await;
    drop(conn);
    assert!(matches!(
        revoked,
        AccessResponse::DbMandateRevoked { revoked: true }
    ));
    assert_eq!(
        s.authorize(&issuer, &transport).await.unwrap_err(),
        "mandate revoked"
    );
}

/// Rights, route and owner are read again for each channel: what was
/// true when the transport opened is not enough.
#[tokio::test]
async fn attack_channel_after_rights_route_or_owner_changed_is_rejected() {
    let (issuer, _) = key();

    // The rule no longer names the engine.
    let s = Scenario::new().await;
    let (_, transport) = s.open_transport().await;
    s.sql(&format!(
        "UPDATE access_rules SET allowed_protocols = ARRAY['mysql'] WHERE id = {}",
        s.rule_id
    ))
    .await;
    assert_eq!(
        s.authorize(&issuer, &transport).await.unwrap_err(),
        "access rule no longer grants this engine"
    );

    // The route moved.
    let s = Scenario::new().await;
    let (_, transport) = s.open_transport().await;
    s.sql(&format!(
        "UPDATE assets SET db_route_revision = db_route_revision + 1 WHERE id = {}",
        s.asset_id
    ))
    .await;
    assert_eq!(
        s.authorize(&issuer, &transport).await.unwrap_err(),
        "route of the asset changed since the transport opened"
    );

    // The owner was disabled.
    let s = Scenario::new().await;
    let (_, transport) = s.open_transport().await;
    s.sql(&format!(
        "UPDATE users SET is_active = false WHERE id = {}",
        s.user_id
    ))
    .await;
    assert_eq!(
        s.authorize(&issuer, &transport).await.unwrap_err(),
        "owner inactive"
    );

    // The asset was deleted.
    let s = Scenario::new().await;
    let (_, transport) = s.open_transport().await;
    s.sql(&format!(
        "UPDATE assets SET is_deleted = true, deleted_at = NOW(), connection_config = '{{}}' WHERE id = {}",
        s.asset_id
    ))
    .await;
    assert_eq!(
        s.authorize(&issuer, &transport).await.unwrap_err(),
        "asset unavailable"
    );
    assert!(s.sessions().await.is_empty());
}

/// The gateway is read again too: a key that no longer matches, or a
/// deleted gateway, ends the channels of an open transport.
#[tokio::test]
async fn attack_channel_through_a_gateway_that_stopped_being_usable_is_rejected() {
    let (issuer, _) = key();
    for change in [
        "connection_config = connection_config || '{\"ssh_host_key_mismatch\": true}'::jsonb",
        "connection_config = connection_config - 'ssh_host_key'",
        "is_deleted = true, deleted_at = NOW(), connection_config = '{}'",
    ] {
        let pool = pool_sized(2);
        let gateway_id = insert_gateway(&pool, gateway_config()).await;
        let s = Scenario::in_pool(pool, RuleSpec::default(), Some(gateway_id)).await;
        let (_, transport) = s.open_transport().await;
        assert!(
            s.authorize(&issuer, &transport).await.is_ok(),
            "before: {change}"
        );
        s.sql(&format!(
            "UPDATE assets SET {change} WHERE id = {gateway_id}"
        ))
        .await;
        assert_eq!(
            s.authorize(&issuer, &transport).await.unwrap_err(),
            "route of the asset cannot be used",
            "{change}"
        );
    }
}

/// A connection never outlives its transport: its deadline is the
/// earlier of the rule's duration from now and the transport's own.
#[tokio::test]
async fn channel_deadline_is_bounded_by_the_rule_and_by_the_transport() {
    let s = Scenario::with(
        RuleSpec {
            max_session_duration: Some(3600),
            ..RuleSpec::default()
        },
        None,
    )
    .await;
    let (issuer, _) = key();
    let (hash, _) = s.issue().await;
    let opened = Utc::now();
    let transport = s
        .resolve_at(hash, CLIENT_IP, opened, DEFAULT_MAX_TRANSPORTS)
        .await
        .expect("transport");
    let transport_deadline = transport.transport_deadline.expect("deadline");
    assert_eq!(
        transport_deadline,
        (opened + Duration::seconds(3600)).timestamp()
    );

    // A channel opened at once: one hour from now, which is the same.
    let early = s
        .authorize_at(
            &issuer,
            &transport.transport_id,
            opened,
            DEFAULT_MAX_CHANNELS,
        )
        .await
        .expect("authorized");
    assert_eq!(early.session_deadline, Some(transport_deadline));

    // A channel opened 50 minutes later would run 60 more minutes by
    // the rule: it stops with the transport, 10 minutes on.
    let late = s
        .authorize_at(
            &issuer,
            &transport.transport_id,
            opened + Duration::minutes(50),
            DEFAULT_MAX_CHANNELS,
        )
        .await
        .expect("authorized");
    assert_eq!(late.session_deadline, Some(transport_deadline));

    // Past the deadline of the transport: nothing.
    assert_eq!(
        s.authorize_at(
            &issuer,
            &transport.transport_id,
            opened + Duration::minutes(61),
            DEFAULT_MAX_CHANNELS,
        )
        .await
        .unwrap_err(),
        "transport deadline past"
    );
}

#[tokio::test]
async fn attack_channel_beyond_the_quota_of_a_transport_is_rejected() {
    let s = Scenario::new().await;
    let (issuer, _) = key();
    let (_, transport) = s.open_transport().await;
    let now = Utc::now();
    for _ in 0..2 {
        assert!(s.authorize_at(&issuer, &transport, now, 2).await.is_ok());
    }
    assert_eq!(
        s.authorize_at(&issuer, &transport, now, 2)
            .await
            .unwrap_err(),
        "transport closed meanwhile, or channel quota reached"
    );
    assert_eq!(s.sessions().await.len(), 2);
    // A connection that ended frees its place.
    s.sql(&format!(
        "UPDATE proxy_sessions SET status = 'disconnected', disconnected_at = now() \
         WHERE id = (SELECT min(id) FROM proxy_sessions WHERE user_id = {})",
        s.user_id
    ))
    .await;
    assert!(s.authorize_at(&issuer, &transport, now, 2).await.is_ok());
    // And the quota of one transport is not the quota of another.
    let (hash, _) = s.issue().await;
    let other = s.resolve(hash).await.expect("second transport");
    assert!(
        s.authorize_at(&issuer, &other.transport_id, now, 2)
            .await
            .is_ok()
    );
}

/// Eight channels asked at once on one transport against a quota of
/// three: exactly three session rows exist afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_concurrent_channels_never_exceed_the_quota() {
    let pool = pool_sized(10);
    let s = Scenario::in_pool(pool.clone(), RuleSpec::default(), None).await;
    let (_, transport) = s.open_transport().await;
    let issuer = std::sync::Arc::new(TokenIssuerKey::generate().expect("random"));
    let now = Utc::now();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        let issuer = issuer.clone();
        let transport = transport.clone();
        tasks.push(tokio::spawn(async move {
            let mut conn = pool.get().await.unwrap();
            authorize_channel(&mut conn, &issuer, &transport, now, 3)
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
    assert_eq!(accepted, 3, "the quota decides, not the timing");
    assert_eq!(s.sessions().await.len(), 3);
}

/// Each authorized channel has its own session and its own token.
#[tokio::test]
async fn each_channel_has_its_own_session_and_token() {
    let s = Scenario::new().await;
    let (issuer, _) = key();
    let (_, transport) = s.open_transport().await;
    let a = s.authorize(&issuer, &transport).await.expect("a");
    let b = s.authorize(&issuer, &transport).await.expect("b");
    assert_ne!(a.session_id, b.session_id);
    assert_ne!(a.session_token, b.session_token);
    assert_eq!(a.transport_id, b.transport_id);
}

// ── transport closure ─────────────────────────────────────────────

impl Scenario {
    async fn close_at(
        &self,
        transport_id: &str,
        cause: DbCloseCause,
        now: DateTime<Utc>,
    ) -> AccessResponse {
        let mut conn = self.pool.get().await.unwrap();
        handle_close_transport(&mut conn, transport_id, cause, now).await
    }

    /// (closed, cause) of a transport row.
    async fn closure(&self, transport_id: &str) -> (bool, Option<String>) {
        let mut conn = self.pool.get().await.unwrap();
        let (closed_at, cause): (Option<DateTime<Utc>>, Option<String>) = db_transports::table
            .filter(db_transports::uuid.eq(Uuid::parse_str(transport_id).unwrap()))
            .select((db_transports::closed_at, db_transports::close_cause))
            .first(&mut conn)
            .await
            .unwrap();
        (closed_at.is_some(), cause)
    }
}

/// A closed transport frees its place in the quota of its mandate,
/// authorizes no further connection, and is closed once: the first
/// cause stays.
#[tokio::test]
async fn closing_a_transport_is_written_once_and_ends_its_channels() {
    let s = Scenario::new().await;
    let (issuer, _) = key();
    let (hash, mandate) = s.issue().await;
    let now = Utc::now();
    let first = s.resolve_at(hash, CLIENT_IP, now, 1).await.expect("first");
    assert!(
        s.resolve_at(hash, CLIENT_IP, now, 1).await.is_err(),
        "the quota of one is taken"
    );
    assert!(s.authorize(&issuer, &first.transport_id).await.is_ok());

    assert!(matches!(
        s.close_at(&first.transport_id, DbCloseCause::Idle, Utc::now())
            .await,
        AccessResponse::DbTransportClosed { closed: true }
    ));
    assert_eq!(
        s.closure(&first.transport_id).await,
        (true, Some("idle".to_string()))
    );
    assert_eq!(s.open_transports(mandate).await, 0);
    // No connection on a closed transport.
    assert_eq!(
        s.authorize(&issuer, &first.transport_id).await.unwrap_err(),
        "transport closed"
    );
    // The place is free again.
    assert!(s.resolve_at(hash, CLIENT_IP, Utc::now(), 1).await.is_ok());

    // A second closure changes nothing: the first cause stays.
    assert!(matches!(
        s.close_at(
            &first.transport_id,
            DbCloseCause::MandateRevoked,
            Utc::now()
        )
        .await,
        AccessResponse::DbTransportClosed { closed: false }
    ));
    assert_eq!(
        s.closure(&first.transport_id).await.1.as_deref(),
        Some("idle")
    );
}

#[tokio::test]
async fn closing_an_unknown_transport_closes_nothing() {
    let s = Scenario::new().await;
    for bogus in ["", "not-a-uuid", &Uuid::new_v4().to_string()] {
        assert!(
            matches!(
                s.close_at(bogus, DbCloseCause::ClientClosed, Utc::now())
                    .await,
                AccessResponse::DbTransportClosed { closed: false }
            ),
            "{bogus:?}"
        );
    }
}

/// Every cause is a code the row accepts, and a closure reported with
/// a clock behind the opening is still written.
#[tokio::test]
async fn every_cause_is_stored_and_a_late_clock_does_not_block_a_closure() {
    let s = Scenario::new().await;
    for cause in DbCloseCause::ALL {
        let (hash, _) = s.issue().await;
        let transport = s.resolve(hash).await.expect("transport");
        // One hour before the transport opened.
        let behind = Utc::now() - Duration::hours(1);
        assert!(
            matches!(
                s.close_at(&transport.transport_id, cause, behind).await,
                AccessResponse::DbTransportClosed { closed: true }
            ),
            "{cause:?}"
        );
        assert_eq!(
            s.closure(&transport.transport_id).await,
            (true, Some(cause.as_str().to_string())),
            "{cause:?}"
        );
    }
}

/// The socket of a cancel request: authorized for a connection that
/// lives, with a token for that very session, and without a row or a
/// place of the quota.
#[tokio::test]
async fn cancel_is_authorized_for_a_live_connection_and_inserts_nothing() {
    let s = Scenario::new().await;
    let (issuer, verifying) = key();
    let (_, transport) = s.open_transport().await;
    let origin = s.authorize(&issuer, &transport).await.expect("connection");
    let rows_before = s.sessions().await.len();

    let mut conn = s.pool.get().await.unwrap();
    let r = authorize_cancel(
        &mut conn,
        &issuer,
        &transport,
        &origin.session_id,
        Utc::now(),
    )
    .await
    .expect("cancel authorized");
    drop(conn);
    assert_eq!(r.session_id, origin.session_id, "the session that lives");
    assert_eq!(r.transport_id, transport);
    assert_eq!(
        (r.broker_host.as_str(), r.broker_port),
        (origin.broker_host.as_str(), origin.broker_port)
    );
    assert!(r.is_consistent());
    assert_ne!(r.session_token, origin.session_token, "a token of its own");
    SessionToken::verify_bytes(
        &r.session_token,
        &verifying,
        token_now(),
        &Verifier::Supervisor {
            host: r.broker_host.clone(),
            port: r.broker_port,
            target_service: Service::ProxyDb.as_token_discriminant(),
            session_id: origin.session_id.clone(),
        },
    )
    .expect("the supervisor accepts it for the session that lives");
    assert_eq!(s.sessions().await.len(), rows_before, "no row is inserted");

    // A full quota does not refuse a cancel: it takes no place.
    let mut conn = s.pool.get().await.unwrap();
    let full = authorize_channel(&mut conn, &issuer, &transport, Utc::now(), 1).await;
    assert!(full.is_err(), "the quota of one is taken by the connection");
    assert!(
        authorize_cancel(
            &mut conn,
            &issuer,
            &transport,
            &origin.session_id,
            Utc::now()
        )
        .await
        .is_ok()
    );
}

/// What a cancel request may not reach: a connection that ended, an
/// identifier that is no row or no identifier, another user's
/// connection; and nothing at all once the transport is closed.
#[tokio::test]
async fn attack_cancel_for_a_connection_that_is_not_live_or_not_yours_is_refused() {
    let s = Scenario::new().await;
    let other = Scenario::new().await;
    let (issuer, _) = key();
    let (_, transport) = s.open_transport().await;
    let (_, foreign_transport) = other.open_transport().await;
    let mine = s.authorize(&issuer, &transport).await.expect("mine");
    let theirs = other
        .authorize(&issuer, &foreign_transport)
        .await
        .expect("theirs");

    let mut conn = s.pool.get().await.unwrap();
    // Another user's connection, through my tunnel; mine, through
    // theirs.
    for (through, target) in [
        (&transport, &theirs.session_id),
        (&foreign_transport, &mine.session_id),
    ] {
        assert!(
            authorize_cancel(&mut conn, &issuer, through, target, Utc::now())
                .await
                .is_err()
        );
    }
    for bad in [
        Uuid::new_v4().to_string(),
        String::new(),
        "' OR 1=1 --".to_string(),
        transport.clone(),
    ] {
        assert!(
            authorize_cancel(&mut conn, &issuer, &transport, &bad, Utc::now())
                .await
                .is_err(),
            "{bad:?}"
        );
    }

    // A connection that ended.
    let uuid = Uuid::parse_str(&mine.session_id).unwrap();
    for ended in ["disconnected", "terminated", "failed", "expired"] {
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(uuid)))
            .set(proxy_sessions::status.eq(ended))
            .execute(&mut conn)
            .await
            .unwrap();
        assert!(
            authorize_cancel(&mut conn, &issuer, &transport, &mine.session_id, Utc::now())
                .await
                .is_err(),
            "{ended}"
        );
    }
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(uuid)))
        .set(proxy_sessions::status.eq("active"))
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(
        authorize_cancel(&mut conn, &issuer, &transport, &mine.session_id, Utc::now())
            .await
            .is_ok()
    );
    drop(conn);

    // The transport the request comes through is closed: nothing.
    s.close_at(&transport, DbCloseCause::ClientClosed, Utc::now())
        .await;
    let mut conn = s.pool.get().await.unwrap();
    assert!(
        authorize_cancel(&mut conn, &issuer, &transport, &mine.session_id, Utc::now())
            .await
            .is_err()
    );
}

/// The SQL connections of a proxy that is gone are closed with its
/// transports: nobody is left to report their end. One that was
/// served is terminated, one still being established is failed; a
/// row closed before keeps what it had, and a session that is not a
/// SQL connection is not touched.
#[tokio::test]
async fn sql_connections_of_a_previous_proxy_instance_are_closed_with_its_transports() {
    let s = Scenario::alone().await;
    let (issuer, _) = key();
    let mut conn = s.pool.get().await.unwrap();
    let _ = handle_close_orphan_transports(&mut conn, Utc::now()).await;
    drop(conn);

    let (hash, _mandate) = s.issue().await;
    let transport = s.resolve(hash).await.expect("transport");
    let served = s
        .authorize(&issuer, &transport.transport_id)
        .await
        .expect("a");
    let opening = s
        .authorize(&issuer, &transport.transport_id)
        .await
        .expect("b");
    let ended = s
        .authorize(&issuer, &transport.transport_id)
        .await
        .expect("c");

    let mut conn = s.pool.get().await.unwrap();
    let set = |session: &str, status: &'static str| {
        let uuid = Uuid::parse_str(session).unwrap();
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(uuid)))
            .set(proxy_sessions::status.eq(status))
    };
    set(&served.session_id, "active")
        .execute(&mut conn)
        .await
        .unwrap();
    set(&ended.session_id, "disconnected")
        .execute(&mut conn)
        .await
        .unwrap();
    // A live session of another protocol of the same user.
    let other = Uuid::new_v4();
    let ip: IpNetwork = "192.0.2.10".parse().unwrap();
    diesel::insert_into(proxy_sessions::table)
        .values((
            proxy_sessions::uuid.eq(other),
            proxy_sessions::user_id.eq(s.user_id),
            proxy_sessions::asset_id.eq(s.asset_id),
            proxy_sessions::credential_id.eq("local"),
            proxy_sessions::credential_username.eq("root"),
            proxy_sessions::session_type.eq("ssh"),
            proxy_sessions::status.eq("active"),
            proxy_sessions::client_ip.eq(ip),
            proxy_sessions::is_recorded.eq(false),
            proxy_sessions::bytes_sent.eq(0i64),
            proxy_sessions::bytes_received.eq(0i64),
            proxy_sessions::commands_count.eq(0i32),
            proxy_sessions::metadata.eq(serde_json::json!({})),
        ))
        .execute(&mut conn)
        .await
        .unwrap();

    let answer = handle_close_orphan_transports(&mut conn, Utc::now()).await;
    assert!(matches!(
        answer,
        AccessResponse::DbOrphanTransportsClosed { closed: 1 }
    ));

    let state = |session: String| {
        let uuid = Uuid::parse_str(&session).unwrap();
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(uuid))
            .select((
                proxy_sessions::status,
                proxy_sessions::disconnected_at.is_not_null(),
                proxy_sessions::termination_reason,
            ))
    };
    let got: (String, bool, Option<String>) = state(served.session_id.clone())
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        got,
        (
            "terminated".to_string(),
            true,
            Some(ORPHAN_SESSION_REASON.to_string())
        )
    );
    let got: (String, bool, Option<String>) = state(opening.session_id.clone())
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        got,
        (
            "failed".to_string(),
            true,
            Some(ORPHAN_SESSION_REASON.to_string())
        )
    );
    let got: (String, bool, Option<String>) = state(ended.session_id.clone())
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(got, ("disconnected".to_string(), false, None));
    let got: (String, bool, Option<String>) =
        state(other.to_string()).first(&mut conn).await.unwrap();
    assert_eq!(got, ("active".to_string(), false, None));

    // Clean up the foreign row.
    diesel::delete(proxy_sessions::table.filter(proxy_sessions::uuid.eq(other)))
        .execute(&mut conn)
        .await
        .unwrap();
}

/// A proxy that starts holds nothing: what is still open in the table
/// was held by an instance that is gone. All of it is closed, as
/// `proxy_gone`; what was closed before keeps its own cause; the
/// places in the quotas are free again, and no connection is
/// authorized on an orphan.
#[tokio::test]
async fn transports_of_a_previous_proxy_instance_are_closed_at_its_restart() {
    let s = Scenario::alone().await;
    let (issuer, _) = key();
    // Other tests may have left open rows in the shared database:
    // start from a table with none.
    let mut conn = s.pool.get().await.unwrap();
    let _ = handle_close_orphan_transports(&mut conn, Utc::now()).await;
    drop(conn);

    let (hash, mandate) = s.issue().await;
    let now = Utc::now();
    let closed_before = s.resolve_at(hash, CLIENT_IP, now, 3).await.expect("a");
    let orphan_one = s.resolve_at(hash, CLIENT_IP, now, 3).await.expect("b");
    let orphan_two = s.resolve_at(hash, CLIENT_IP, now, 3).await.expect("c");
    assert!(
        s.resolve_at(hash, CLIENT_IP, now, 3).await.is_err(),
        "quota of three"
    );
    s.close_at(
        &closed_before.transport_id,
        DbCloseCause::ClientClosed,
        Utc::now(),
    )
    .await;

    let mut conn = s.pool.get().await.unwrap();
    let answer = handle_close_orphan_transports(&mut conn, Utc::now()).await;
    assert!(matches!(
        answer,
        AccessResponse::DbOrphanTransportsClosed { closed: 2 }
    ));
    // A second start finds nothing left.
    assert!(matches!(
        handle_close_orphan_transports(&mut conn, Utc::now()).await,
        AccessResponse::DbOrphanTransportsClosed { closed: 0 }
    ));
    drop(conn);

    assert_eq!(
        s.closure(&closed_before.transport_id).await.1.as_deref(),
        Some("client_closed"),
        "a closure already written keeps its cause"
    );
    for orphan in [&orphan_one, &orphan_two] {
        assert_eq!(
            s.closure(&orphan.transport_id).await,
            (true, Some("proxy_gone".to_string()))
        );
        assert_eq!(
            s.authorize(&issuer, &orphan.transport_id)
                .await
                .unwrap_err(),
            "transport closed"
        );
    }
    assert_eq!(s.open_transports(mandate).await, 0);
    // The mandate is untouched: inside its window it opens again.
    assert!(s.resolve_at(hash, CLIENT_IP, Utc::now(), 3).await.is_ok());
}

// ---------------------------------------------------------------------
// The test of a route, asked by an administrator
// ---------------------------------------------------------------------

/// A test needs no mandate, no transport and no rule: the answer is
/// built from the asset as it is stored, the token is signed for the
/// SQL proxy and that endpoint, and nothing is written.
#[tokio::test]
async fn probe_is_authorized_for_the_stored_route_and_writes_nothing() {
    let s = Scenario::new().await;
    let (issuer, verifying) = key();
    let mut conn = s.pool.get().await.unwrap();
    let now = Utc::now();
    let r = authorize_probe(
        &mut conn,
        &issuer,
        &s.user_uuid.to_string(),
        &s.asset_uuid.to_string(),
        now,
    )
    .await
    .expect("authorized");
    drop(conn);

    assert!(r.is_consistent());
    assert!(r.mandate_uuid.is_empty() && r.transport_id.is_empty());
    assert_eq!(r.asset_uuid, s.asset_uuid.to_string());
    assert_eq!(r.protocol, "postgres");
    assert_eq!(
        (r.broker_host.as_str(), r.broker_port),
        ("db01.contoso.com", 5432)
    );
    assert_eq!(r.sql_password_ciphertext.as_deref(), Some("v1:c"));
    let deadline = r.session_deadline.expect("a test is bounded");
    assert!(deadline > now.timestamp() && deadline <= now.timestamp() + PROBE_SECONDS);

    SessionToken::verify_bytes(
        &r.session_token,
        &verifying,
        token_now(),
        &Verifier::Supervisor {
            host: "db01.contoso.com".into(),
            port: 5432,
            target_service: Service::ProxyDb.as_token_discriminant(),
            session_id: r.session_id.clone(),
        },
    )
    .expect("the supervisor accepts it for that endpoint");
    // No session row, no transport, no mandate.
    assert!(s.sessions().await.is_empty());
    let mut conn = s.pool.get().await.unwrap();
    let transports: i64 = db_transports::table
        .filter(db_transports::user_id.eq(s.user_id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(transports, 0);
}

/// What is not a SQL asset that lives, and who is not an account that
/// lives, get no test.
#[tokio::test]
async fn probe_is_refused_for_an_unknown_asset_and_an_inactive_caller() {
    let s = Scenario::new().await;
    let (issuer, _) = key();
    let user = s.user_uuid.to_string();
    let asset = s.asset_uuid.to_string();
    let mut conn = s.pool.get().await.unwrap();
    for (u, a) in [
        (user.as_str(), Uuid::new_v4().to_string()),
        (Uuid::new_v4().to_string().as_str(), asset.clone()),
        ("not-a-uuid", asset.clone()),
    ]
    .map(|(u, a)| (u.to_string(), a))
    {
        assert!(
            authorize_probe(&mut conn, &issuer, &u, &a, Utc::now())
                .await
                .is_err(),
            "{u} {a}"
        );
    }
    drop(conn);
    s.sql(&format!(
        "UPDATE users SET is_active = false WHERE id = {}",
        s.user_id
    ))
    .await;
    let mut conn = s.pool.get().await.unwrap();
    assert_eq!(
        authorize_probe(&mut conn, &issuer, &user, &asset, Utc::now())
            .await
            .err(),
        Some("caller inactive")
    );
}

/// Without a policy to decide `assets:manage`, the verb refuses: the
/// permission is never taken from what the caller says.
#[tokio::test]
async fn attack_probe_without_a_permission_decision_is_refused() {
    let s = Scenario::new().await;
    let (issuer, _) = key();
    let answer = handle_issue_probe(
        &s.pool,
        None,
        &issuer,
        &s.user_uuid.to_string(),
        &s.asset_uuid.to_string(),
    )
    .await;
    assert!(matches!(answer, AccessResponse::DbChannelRefused));
}
