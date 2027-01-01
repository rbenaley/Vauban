//! Tests of the SFTP mandates.
//!
//! Layers, in the order of the test pyramid:
//!
//! - unit: the two clocks, the display prefix, the pinned key, the
//!   resolution counter, every refusal of issuance and resolution;
//! - invariants: what a refusal and an answer may carry;
//! - properties: the window and the deadline against arbitrary terms;
//! - battle: concurrent resolutions, concurrent issuances;
//! - end to end: on the real database, from issuance to a token a
//!   verifier accepts.

use super::*;
use crate::handlers::handle_access_request;
use crate::schema::{access_rules, asset_asset_groups, asset_groups, user_groups, vauban_groups};
use chrono::Duration;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use proptest::prelude::*;
use shared::messages::AccessRequest;
use shared::session_token::Verifier;
use shared::sftp_mandate::{
    REVOKE_REASON_OWNER, REVOKE_REASON_SUPERVISOR, format_secret, hash_secret,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

const CLIENT_IP: &str = "192.0.2.10";
const OTHER_IP: &str = "192.0.2.77";
const HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKeyOfTheTargetAssetForTests";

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

fn pool() -> DbPool {
    pool_sized(2)
}

/// A fresh secret and its hash.
fn new_secret() -> (String, [u8; 32]) {
    let mut random = [0u8; 32];
    random[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    random[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let secret = format_secret(&random);
    let hash = hash_secret(&secret).unwrap().to_bytes();
    (secret, hash)
}

async fn insert_user(pool: &DbPool) -> (i32, Uuid) {
    let name = unique("sftpu");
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

async fn insert_asset(pool: &DbPool, asset_type: &str, config: serde_json::Value) -> (i32, Uuid) {
    let name = unique("sftpa");
    let mut conn = pool.get().await.unwrap();
    diesel::insert_into(assets::table)
        .values((
            assets::name.eq(&name),
            assets::hostname.eq(format!("{name}.contoso.com")),
            assets::port.eq(22i32),
            assets::asset_type.eq(asset_type),
            assets::status.eq("online"),
            assets::connection_config.eq(config),
            assets::connection_username.eq("deploy"),
        ))
        .returning((assets::id, assets::uuid))
        .get_result(&mut conn)
        .await
        .unwrap()
}

fn ssh_config() -> serde_json::Value {
    serde_json::json!({
        "auth_type": "password",
        "password": "v1:ciphertext-of-the-password",
        "ssh_host_key": HOST_KEY,
    })
}

struct RuleSpec<'a> {
    protocols: &'a [&'a str],
    require_approval: bool,
    max_session_duration: Option<i32>,
}

impl Default for RuleSpec<'_> {
    fn default() -> Self {
        Self {
            protocols: &["sftp"],
            require_approval: false,
            max_session_duration: None,
        }
    }
}

/// Group the user, group the asset, write the rule. Returns the rule id.
async fn link_rule(pool: &DbPool, user_id: i32, asset_id: Option<i32>, spec: RuleSpec<'_>) -> i32 {
    let mut conn = pool.get().await.unwrap();
    let group_id: i32 = diesel::insert_into(vauban_groups::table)
        .values((
            vauban_groups::name.eq(unique("sftpg")),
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
    let ag_name = unique("sftpag");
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
    if let Some(asset_id) = asset_id {
        diesel::insert_into(asset_asset_groups::table)
            .values((
                asset_asset_groups::asset_id.eq(asset_id),
                asset_asset_groups::asset_group_id.eq(asset_group_id),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let protocols: Vec<Option<String>> = spec
        .protocols
        .iter()
        .map(|p| Some((*p).to_string()))
        .collect();
    diesel::insert_into(access_rules::table)
        .values((
            access_rules::name.eq(unique("sftprule")),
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

/// An approved request of `session_type`, expiring at `expires_at`.
async fn insert_approval(
    pool: &DbPool,
    user_id: i32,
    asset_id: i32,
    session_type: &str,
    expires_at: DateTime<Utc>,
    max_session_duration: Option<i32>,
) -> Uuid {
    let (approver_id, _) = insert_user(pool).await;
    let mut conn = pool.get().await.unwrap();
    let uuid = Uuid::new_v4();
    let ip: IpNetwork = "192.0.2.10/32".parse().unwrap();
    diesel::insert_into(proxy_sessions::table)
        .values((
            proxy_sessions::uuid.eq(uuid),
            proxy_sessions::user_id.eq(user_id),
            proxy_sessions::asset_id.eq(asset_id),
            proxy_sessions::credential_id.eq("local"),
            proxy_sessions::credential_username.eq("deploy"),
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
    uuid
}

/// A user, an SSH asset with a pinned key, and a rule granting `sftp`.
struct Scenario {
    pool: DbPool,
    user_id: i32,
    user_uuid: Uuid,
    asset_id: i32,
    asset_uuid: Uuid,
    rule_id: i32,
    key: TokenIssuerKey,
}

impl Scenario {
    async fn new() -> Self {
        Self::with_rule(RuleSpec::default()).await
    }

    async fn with_rule(spec: RuleSpec<'_>) -> Self {
        let pool = pool();
        let (user_id, user_uuid) = insert_user(&pool).await;
        let (asset_id, asset_uuid) = insert_asset(&pool, "ssh", ssh_config()).await;
        let rule_id = link_rule(&pool, user_id, Some(asset_id), spec).await;
        Self {
            pool,
            user_id,
            user_uuid,
            asset_id,
            asset_uuid,
            rule_id,
            key: TokenIssuerKey::generate().expect("random"),
        }
    }

    async fn issue_at(&self, hash: [u8; 32], now: DateTime<Utc>) -> AccessResponse {
        issue_for(&self.pool, self.user_uuid, self.asset_uuid, hash, now).await
    }

    /// Issue a fresh mandate now; returns the hash and the mandate uuid.
    async fn issue(&self) -> ([u8; 32], Uuid) {
        let (_, hash) = new_secret();
        match self.issue_at(hash, Utc::now()).await {
            AccessResponse::SftpMandateIssued { mandate_uuid, .. } => {
                (hash, Uuid::parse_str(&mandate_uuid).unwrap())
            }
            other => panic!("expected SftpMandateIssued, got {other:?}"),
        }
    }

    async fn resolve_at(
        &self,
        hash: [u8; 32],
        peer: &str,
        now: DateTime<Utc>,
    ) -> Result<SftpMandateResolution, &'static str> {
        let mut conn = self.pool.get().await.unwrap();
        resolve(&mut conn, &self.key, hash, peer, now).await
    }

    async fn resolve(&self, hash: [u8; 32]) -> Result<SftpMandateResolution, &'static str> {
        self.resolve_at(hash, CLIENT_IP, Utc::now()).await
    }
}

async fn issue_for(
    pool: &DbPool,
    user_uuid: Uuid,
    asset_uuid: Uuid,
    hash: [u8; 32],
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
            secret_prefix: "vbs_0a1b",
            client_ip: CLIENT_IP,
            issued_from: SftpIssuedFrom::AssetList,
            parent_session_id: None,
        },
        now,
        DEFAULT_MAX_MANDATE_MINUTES,
    )
    .await
}

fn assert_denied(resp: AccessResponse, expected: SftpMandateDenial) {
    match resp {
        AccessResponse::SftpMandateDenied { reason } => assert_eq!(reason, expected),
        other => panic!("expected SftpMandateDenied({expected:?}), got {other:?}"),
    }
}

fn t0() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

// =====================================================================
// Unit: pure functions
// =====================================================================

#[test]
fn max_mandate_minutes_reads_a_plain_integer() {
    assert_eq!(max_mandate_minutes_from(Some("15")), 15);
    assert_eq!(max_mandate_minutes_from(Some(" 30 ")), 30);
    assert_eq!(max_mandate_minutes_from(Some("1440")), 1440);
}

#[test]
fn max_mandate_minutes_falls_back_to_the_default() {
    for raw in [
        None,
        Some(""),
        Some("0"),
        Some("-5"),
        Some("1441"),
        Some("abc"),
        Some("1.5"),
    ] {
        assert_eq!(
            max_mandate_minutes_from(raw),
            DEFAULT_MAX_MANDATE_MINUTES,
            "{raw:?}"
        );
    }
}

#[test]
fn default_and_ceiling_are_pinned() {
    assert_eq!(DEFAULT_MAX_MANDATE_MINUTES, 15);
    assert_eq!(MAX_MANDATE_MINUTES_CEILING, 1440);
    assert_eq!(MAX_RESOLUTIONS_PER_MINUTE, 20);
    assert_eq!(RESOLUTION_COUNTER_CAPACITY, 4096);
    assert_eq!(MAX_MANDATE_MINUTES_ENV, "VAUBAN_SFTP_MAX_MANDATE_MINUTES");
}

#[test]
fn window_without_approval_is_the_configured_length() {
    assert_eq!(
        opening_window_end(t0(), 15, None),
        Some(t0() + Duration::minutes(15))
    );
}

#[test]
fn window_is_shortened_by_an_earlier_approval_expiry() {
    let expiry = t0() + Duration::minutes(4);
    assert_eq!(opening_window_end(t0(), 15, Some(expiry)), Some(expiry));
}

#[test]
fn window_ignores_a_later_approval_expiry() {
    let expiry = t0() + Duration::hours(4);
    assert_eq!(
        opening_window_end(t0(), 15, Some(expiry)),
        Some(t0() + Duration::minutes(15))
    );
}

#[test]
fn window_is_absent_when_the_approval_is_already_over() {
    assert_eq!(opening_window_end(t0(), 15, Some(t0())), None);
    assert_eq!(
        opening_window_end(t0(), 15, Some(t0() - Duration::seconds(1))),
        None
    );
}

#[test]
fn window_clamps_an_out_of_range_length() {
    assert_eq!(
        opening_window_end(t0(), 0, None),
        Some(t0() + Duration::minutes(1))
    );
    assert_eq!(
        opening_window_end(t0(), 1_000_000, None),
        Some(t0() + Duration::minutes(MAX_MANDATE_MINUTES_CEILING))
    );
}

#[test]
fn deadline_is_absent_without_any_term() {
    assert_eq!(connection_deadline(t0(), None, None), None);
    // No time at all is over at once.
    assert_eq!(connection_deadline(t0(), Some(0), None), Some(t0()));
    assert_eq!(connection_deadline(t0(), Some(-3), None), Some(t0()));
}

#[test]
fn deadline_from_the_duration_alone() {
    assert_eq!(
        connection_deadline(t0(), Some(600), None),
        Some(t0() + Duration::seconds(600))
    );
}

#[test]
fn deadline_from_the_approval_alone() {
    let expiry = t0() + Duration::hours(2);
    assert_eq!(connection_deadline(t0(), None, Some(expiry)), Some(expiry));
}

#[test]
fn deadline_is_the_earlier_of_the_two_terms() {
    let expiry = t0() + Duration::seconds(300);
    assert_eq!(
        connection_deadline(t0(), Some(600), Some(expiry)),
        Some(expiry)
    );
    assert_eq!(
        connection_deadline(t0(), Some(60), Some(expiry)),
        Some(t0() + Duration::seconds(60))
    );
}

#[test]
fn display_prefix_must_be_the_head_of_a_secret() {
    assert!(is_valid_display_prefix("vbs_0a1b"));
    for bad in [
        "",
        "vbs_",
        "vbs_0a1",
        "vbs_0a1bc",
        "vbn_0a1b",
        "vbs_0A1B",
        "vbs_zzzz",
        "<b>x</b>",
    ] {
        assert!(!is_valid_display_prefix(bad), "{bad:?}");
    }
}

#[test]
fn pinned_key_is_absent_after_a_recorded_mismatch() {
    assert_eq!(pinned_host_key(&ssh_config()).as_deref(), Some(HOST_KEY));
    assert_eq!(pinned_host_key(&serde_json::json!({})), None);
    assert_eq!(
        pinned_host_key(&serde_json::json!({"ssh_host_key": ""})),
        None
    );
    assert_eq!(
        pinned_host_key(&serde_json::json!({
            "ssh_host_key": HOST_KEY,
            "ssh_host_key_mismatch": true,
        })),
        None
    );
}

#[test]
fn counter_admits_up_to_the_limit_then_refuses() {
    let mut counter = ResolutionCounter::default();
    for _ in 0..MAX_RESOLUTIONS_PER_MINUTE {
        assert!(counter.admit(7, 120));
    }
    assert!(!counter.admit(7, 121));
    assert!(!counter.admit(7, 179));
}

#[test]
fn counter_starts_again_at_the_next_minute() {
    let mut counter = ResolutionCounter::default();
    for _ in 0..MAX_RESOLUTIONS_PER_MINUTE {
        assert!(counter.admit(7, 120));
    }
    assert!(!counter.admit(7, 150));
    assert!(counter.admit(7, 180));
}

#[test]
fn counter_keeps_mandates_apart() {
    let mut counter = ResolutionCounter::default();
    for _ in 0..MAX_RESOLUTIONS_PER_MINUTE {
        assert!(counter.admit(1, 0));
    }
    assert!(!counter.admit(1, 0));
    assert!(counter.admit(2, 0));
}

#[test]
fn counter_is_bounded_and_fails_closed_when_full() {
    let mut counter = ResolutionCounter::default();
    for id in 0..RESOLUTION_COUNTER_CAPACITY {
        assert!(counter.admit(i32::try_from(id).unwrap(), 0));
    }
    assert_eq!(counter.len(), RESOLUTION_COUNTER_CAPACITY);
    // Full of mandates of this very minute: a new one is refused.
    assert!(!counter.admit(i32::MAX, 30));
    assert_eq!(counter.len(), RESOLUTION_COUNTER_CAPACITY);
    // A minute later the old entries are dropped to make room.
    assert!(counter.admit(i32::MAX, 60));
    assert_eq!(counter.len(), 1);
    assert!(!counter.is_empty());
}

// =====================================================================
// Invariants: what crosses the boundary
// =====================================================================

#[test]
fn refusal_of_a_resolution_carries_nothing() {
    // The variant is declared without a field: the proxy cannot be told
    // why. A field added later breaks this text match.
    let src = include_str!("../../shared/src/messages.rs");
    assert!(src.contains("\n    SftpMandateRefused,\n"));
}

#[test]
fn module_reads_no_clear_credential() {
    // The resolution forwards vault ciphertexts as stored. The module
    // has no vault client and never names a decryption.
    let src = include_str!("sftp_mandate.rs");
    for forbidden in ["decrypt", "VaultClient", "vault::"] {
        assert!(!src.contains(forbidden), "`{forbidden}` in sftp_mandate.rs");
    }
}

#[test]
fn address_list_query_selects_no_hash() {
    let src = include_str!("sftp_mandate.rs");
    let body = src
        .split("pub async fn handle_list_addresses")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("handle_list_addresses body");
    assert!(!body.contains("secret_hash"));
    assert!(!body.contains("secret_prefix"));
}

/// An approval counts only when it is an approval of `sftp`. The
/// lookup is shared by the mandate families and filters on the
/// protocol it is given; this module gives it `sftp` and nothing else.
#[test]
fn approval_lookup_filters_on_the_sftp_session_type() {
    let lookup = include_str!("mandate_grant.rs");
    let body = lookup
        .split("async fn find_approval")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("find_approval body");
    assert!(body.contains("proxy_sessions::session_type.eq(protocol)"));

    let src = include_str!("sftp_mandate.rs");
    let prod = src.split("#[cfg(test)]").next().expect("production half");
    let grant = prod
        .split("async fn evaluate_grant")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("evaluate_grant body");
    assert!(grant.contains("crate::mandate_grant::evaluate("));
    assert!(grant.contains("PROTOCOL_SFTP,"));
    // No other protocol is ever handed to the lookup from here.
    assert_eq!(prod.matches("mandate_grant::evaluate(").count(), 1);
}

// =====================================================================
// Properties
// =====================================================================

proptest! {
    #[test]
    fn window_never_exceeds_the_configured_length(
        max_minutes in -10i64..100_000,
        approval_offset in proptest::option::of(-100_000i64..10_000_000),
    ) {
        let issued = t0();
        let approval = approval_offset.map(|s| issued + Duration::seconds(s));
        if let Some(end) = opening_window_end(issued, max_minutes, approval) {
            let effective = max_minutes.clamp(1, MAX_MANDATE_MINUTES_CEILING);
            prop_assert!(end > issued);
            prop_assert!(end <= issued + Duration::minutes(effective));
            if let Some(expiry) = approval {
                prop_assert!(end <= expiry);
            }
        } else {
            // No window only when the approval is already over.
            prop_assert!(approval.is_some_and(|e| e <= issued));
        }
    }

    #[test]
    fn deadline_is_never_after_any_of_its_terms(
        duration in proptest::option::of(-10i32..10_000_000),
        approval_offset in proptest::option::of(-100_000i64..10_000_000),
    ) {
        let opened = t0();
        let approval = approval_offset.map(|s| opened + Duration::seconds(s));
        let deadline = connection_deadline(opened, duration, approval);
        let positive = duration.filter(|d| *d > 0);
        match deadline {
            Some(d) => {
                if let Some(expiry) = approval {
                    prop_assert!(d <= expiry);
                }
                if let Some(secs) = positive {
                    prop_assert!(d <= opened + Duration::seconds(i64::from(secs)));
                }
            }
            None => prop_assert!(positive.is_none() && approval.is_none()),
        }
    }

    #[test]
    fn counter_never_admits_more_than_the_limit_in_a_minute(
        calls in proptest::collection::vec((0i32..4, 0i64..60), 0..400),
    ) {
        let mut counter = ResolutionCounter::default();
        let mut admitted: HashMap<i32, u32> = HashMap::new();
        for (id, second) in calls {
            if counter.admit(id, 6000 + second) {
                *admitted.entry(id).or_default() += 1;
            }
        }
        for count in admitted.values() {
            prop_assert!(*count <= MAX_RESOLUTIONS_PER_MINUTE);
        }
    }

    #[test]
    fn display_prefix_accepts_only_the_exact_shape(candidate in ".{0,12}") {
        let expected = candidate.len() == 8
            && candidate.starts_with("vbs_")
            && candidate[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        prop_assert_eq!(is_valid_display_prefix(&candidate), expected);
    }

    #[test]
    fn configured_minutes_are_always_within_bounds(raw in ".{0,8}") {
        let minutes = max_mandate_minutes_from(Some(&raw));
        prop_assert!((1..=MAX_MANDATE_MINUTES_CEILING).contains(&minutes));
    }
}

// =====================================================================
// Unit on the database: issuance
// =====================================================================

#[tokio::test]
async fn issue_writes_a_live_mandate_with_the_configured_window() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    let now = Utc::now();
    let AccessResponse::SftpMandateIssued {
        mandate_uuid,
        window_ends_at,
    } = s.issue_at(hash, now).await
    else {
        panic!("issuance refused");
    };
    assert_eq!(window_ends_at, (now + Duration::minutes(15)).timestamp());

    let mut conn = s.pool.get().await.unwrap();
    let (stored_hash, ip, from, revoked): (String, IpNetwork, String, Option<DateTime<Utc>>) =
        sftp_mandates::table
            .filter(sftp_mandates::uuid.eq(Uuid::parse_str(&mandate_uuid).unwrap()))
            .select((
                sftp_mandates::secret_hash,
                sftp_mandates::allowed_ip,
                sftp_mandates::issued_from,
                sftp_mandates::revoked_at,
            ))
            .first(&mut conn)
            .await
            .unwrap();
    assert_eq!(stored_hash, SecretHash::from_bytes(hash).to_hex());
    assert_eq!(ip.ip().to_string(), CLIENT_IP);
    assert_eq!(from, "asset_list");
    assert!(revoked.is_none());
}

#[tokio::test]
async fn issue_replaces_the_previous_mandate_of_the_pair() {
    let s = Scenario::new().await;
    let (first_hash, first_uuid) = s.issue().await;
    let (second_hash, _) = s.issue().await;

    let mut conn = s.pool.get().await.unwrap();
    let (revoked_at, reason): (Option<DateTime<Utc>>, Option<String>) = sftp_mandates::table
        .filter(sftp_mandates::uuid.eq(first_uuid))
        .select((sftp_mandates::revoked_at, sftp_mandates::revoke_reason))
        .first(&mut conn)
        .await
        .unwrap();
    assert!(revoked_at.is_some());
    assert_eq!(reason.as_deref(), Some("superseded"));
    drop(conn);

    assert_eq!(s.resolve(first_hash).await.unwrap_err(), "mandate revoked");
    assert!(s.resolve(second_hash).await.is_ok());
}

#[tokio::test]
async fn issue_with_a_malformed_request_is_a_bad_request() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    let user = s.user_uuid.to_string();
    let asset = s.asset_uuid.to_string();
    let base = || IssueParams {
        user_uuid: &user,
        asset_uuid: &asset,
        secret_hash: hash,
        secret_prefix: "vbs_0a1b",
        client_ip: CLIENT_IP,
        issued_from: SftpIssuedFrom::Terminal,
        parent_session_id: None,
    };
    let cases: Vec<IssueParams<'_>> = vec![
        IssueParams {
            user_uuid: "not-a-uuid",
            ..base()
        },
        IssueParams {
            asset_uuid: "",
            ..base()
        },
        IssueParams {
            client_ip: "bastion.contoso.com",
            ..base()
        },
        IssueParams {
            client_ip: "192.0.2.10:22",
            ..base()
        },
        IssueParams {
            secret_prefix: "vbn_0a1b",
            ..base()
        },
        IssueParams {
            secret_prefix: "<script>",
            ..base()
        },
        IssueParams {
            parent_session_id: Some("nope"),
            ..base()
        },
    ];
    for params in cases {
        let mut conn = s.pool.get().await.unwrap();
        assert_denied(
            handle_issue(&mut conn, params, Utc::now(), 15).await,
            SftpMandateDenial::BadRequest,
        );
    }
}

#[tokio::test]
async fn issue_records_the_parent_terminal_session() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    let parent = Uuid::new_v4();
    let parent_text = parent.to_string();
    let user = s.user_uuid.to_string();
    let asset = s.asset_uuid.to_string();
    let mut conn = s.pool.get().await.unwrap();
    let resp = handle_issue(
        &mut conn,
        IssueParams {
            user_uuid: &user,
            asset_uuid: &asset,
            secret_hash: hash,
            secret_prefix: "vbs_0a1b",
            client_ip: "::ffff:192.0.2.10",
            issued_from: SftpIssuedFrom::Terminal,
            parent_session_id: Some(&parent_text),
        },
        Utc::now(),
        15,
    )
    .await;
    let AccessResponse::SftpMandateIssued { mandate_uuid, .. } = resp else {
        panic!("issuance refused: {resp:?}");
    };
    let (stored_parent, from, ip): (Option<Uuid>, String, IpNetwork) = sftp_mandates::table
        .filter(sftp_mandates::uuid.eq(Uuid::parse_str(&mandate_uuid).unwrap()))
        .select((
            sftp_mandates::parent_session_id,
            sftp_mandates::issued_from,
            sftp_mandates::allowed_ip,
        ))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(stored_parent, Some(parent));
    assert_eq!(from, "terminal");
    // The mapped form is stored canonical.
    assert_eq!(ip.ip().to_string(), CLIENT_IP);
}

#[tokio::test]
async fn issue_for_an_inactive_user_is_denied() {
    let s = Scenario::new().await;
    let mut conn = s.pool.get().await.unwrap();
    diesel::update(users::table.filter(users::id.eq(s.user_id)))
        .set(users::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let (_, hash) = new_secret();
    assert_denied(
        s.issue_at(hash, Utc::now()).await,
        SftpMandateDenial::NotAllowed,
    );
}

#[tokio::test]
async fn issue_under_a_rule_without_sftp_is_denied() {
    // `sftp` is a protocol of its own: a rule that grants `ssh` grants
    // the terminal, not file transfer.
    let s = Scenario::with_rule(RuleSpec {
        protocols: &["ssh"],
        ..RuleSpec::default()
    })
    .await;
    let (_, hash) = new_secret();
    assert_denied(
        s.issue_at(hash, Utc::now()).await,
        SftpMandateDenial::NotAllowed,
    );
}

#[tokio::test]
async fn issue_without_a_pinned_host_key_is_denied() {
    let pool = pool();
    let (user_id, user_uuid) = insert_user(&pool).await;
    for config in [
        serde_json::json!({"auth_type": "password", "password": "v1:x"}),
        serde_json::json!({"ssh_host_key": HOST_KEY, "ssh_host_key_mismatch": true}),
    ] {
        let (asset_id, asset_uuid) = insert_asset(&pool, "ssh", config).await;
        link_rule(&pool, user_id, Some(asset_id), RuleSpec::default()).await;
        let (_, hash) = new_secret();
        assert_denied(
            issue_for(&pool, user_uuid, asset_uuid, hash, Utc::now()).await,
            SftpMandateDenial::NoPinnedHostKey,
        );
    }
}

#[tokio::test]
async fn issue_under_approval_is_bounded_by_the_approval_expiry() {
    let s = Scenario::with_rule(RuleSpec {
        require_approval: true,
        ..RuleSpec::default()
    })
    .await;
    let (_, hash) = new_secret();
    assert_denied(
        s.issue_at(hash, Utc::now()).await,
        SftpMandateDenial::ApprovalRequired,
    );

    let now = Utc::now();
    let expiry = now + Duration::minutes(5);
    insert_approval(&s.pool, s.user_id, s.asset_id, "sftp", expiry, Some(900)).await;
    let AccessResponse::SftpMandateIssued { window_ends_at, .. } = s.issue_at(hash, now).await
    else {
        panic!("issuance refused under a valid sftp approval");
    };
    assert_eq!(window_ends_at, expiry.timestamp());
}

#[tokio::test]
async fn issue_under_an_expired_approval_is_denied() {
    let s = Scenario::with_rule(RuleSpec {
        require_approval: true,
        ..RuleSpec::default()
    })
    .await;
    let past = Utc::now() - Duration::minutes(1);
    insert_approval(&s.pool, s.user_id, s.asset_id, "sftp", past, None).await;
    let (_, hash) = new_secret();
    assert_denied(
        s.issue_at(hash, Utc::now()).await,
        SftpMandateDenial::ApprovalRequired,
    );
}

// =====================================================================
// Attack tests: issuance
// =====================================================================

#[tokio::test]
async fn attack_ssh_approval_does_not_grant_sftp_mandate() {
    let s = Scenario::with_rule(RuleSpec {
        protocols: &["ssh", "sftp"],
        require_approval: true,
        ..RuleSpec::default()
    })
    .await;
    // A live approval, for the terminal.
    let expiry = Utc::now() + Duration::hours(1);
    insert_approval(&s.pool, s.user_id, s.asset_id, "ssh", expiry, None).await;
    let (_, hash) = new_secret();
    assert_denied(
        s.issue_at(hash, Utc::now()).await,
        SftpMandateDenial::ApprovalRequired,
    );
}

#[tokio::test]
async fn attack_mandate_for_asset_outside_rule_is_rejected() {
    // vauban-web is taken to be compromised: it names an asset the
    // user's rule does not cover.
    let s = Scenario::new().await;
    let (_, foreign_asset) = insert_asset(&s.pool, "ssh", ssh_config()).await;
    let (_, hash) = new_secret();
    assert_denied(
        issue_for(&s.pool, s.user_uuid, foreign_asset, hash, Utc::now()).await,
        SftpMandateDenial::NotAllowed,
    );
    // An asset that does not exist reads the same.
    assert_denied(
        issue_for(&s.pool, s.user_uuid, Uuid::new_v4(), hash, Utc::now()).await,
        SftpMandateDenial::NotAllowed,
    );
}

#[tokio::test]
async fn attack_non_ssh_asset_is_rejected() {
    let pool = pool();
    let (user_id, user_uuid) = insert_user(&pool).await;
    let (asset_id, asset_uuid) = insert_asset(&pool, "rdp", ssh_config()).await;
    // Even a rule that names `sftp` for the group of an RDP asset.
    link_rule(&pool, user_id, Some(asset_id), RuleSpec::default()).await;
    let (_, hash) = new_secret();
    assert_denied(
        issue_for(&pool, user_uuid, asset_uuid, hash, Utc::now()).await,
        SftpMandateDenial::AssetNotSsh,
    );
}

#[tokio::test]
async fn attack_replayed_issuance_with_the_same_hash_is_rejected() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    // Same hash again: the unique index refuses, and the transaction
    // rolls back the revocation of the first mandate.
    assert_denied(
        s.issue_at(hash, Utc::now()).await,
        SftpMandateDenial::Internal,
    );
    assert!(s.resolve(hash).await.is_ok());
}

// =====================================================================
// Unit and attack tests: resolution
// =====================================================================

#[tokio::test]
async fn attack_unknown_secret_is_rejected() {
    let s = Scenario::new().await;
    s.issue().await;
    let (_, other_hash) = new_secret();
    assert_eq!(s.resolve(other_hash).await.unwrap_err(), "unknown secret");
}

#[tokio::test]
async fn attack_revoked_mandate_is_rejected() {
    let s = Scenario::new().await;
    let (hash, mandate_uuid) = s.issue().await;
    let mut conn = s.pool.get().await.unwrap();
    let resp = handle_revoke(
        &mut conn,
        &mandate_uuid.to_string(),
        &s.user_uuid.to_string(),
        REVOKE_REASON_OWNER,
        Utc::now(),
    )
    .await;
    assert!(matches!(
        resp,
        AccessResponse::SftpMandateRevoked { revoked: true }
    ));
    drop(conn);
    assert_eq!(s.resolve(hash).await.unwrap_err(), "mandate revoked");
}

#[tokio::test]
async fn attack_mandate_after_window_is_rejected() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    let issued = Utc::now();
    assert!(matches!(
        s.issue_at(hash, issued).await,
        AccessResponse::SftpMandateIssued { .. }
    ));
    // The last second of the window opens a connection.
    let last = issued + Duration::minutes(15) - Duration::seconds(1);
    assert!(s.resolve_at(hash, CLIENT_IP, last).await.is_ok());
    // The end of the window itself does not.
    let end = issued + Duration::minutes(15);
    assert_eq!(
        s.resolve_at(hash, CLIENT_IP, end).await.unwrap_err(),
        "opening window closed"
    );
    let later = issued + Duration::hours(3);
    assert_eq!(
        s.resolve_at(hash, CLIENT_IP, later).await.unwrap_err(),
        "opening window closed"
    );
}

#[tokio::test]
async fn attack_mandate_from_other_address_is_rejected() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    assert_eq!(
        s.resolve_at(hash, OTHER_IP, Utc::now()).await.unwrap_err(),
        "peer address differs from the issuance address"
    );
    assert_eq!(
        s.resolve_at(hash, "2001:db8::10", Utc::now())
            .await
            .unwrap_err(),
        "peer address differs from the issuance address"
    );
    assert_eq!(
        s.resolve_at(hash, "not an address", Utc::now())
            .await
            .unwrap_err(),
        "peer address unreadable"
    );
}

#[tokio::test]
async fn resolution_accepts_the_mapped_form_of_the_issuance_address() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    assert!(
        s.resolve_at(hash, "::ffff:192.0.2.10", Utc::now())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn attack_rule_disabled_after_issuance_is_rejected() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    let mut conn = s.pool.get().await.unwrap();
    diesel::update(access_rules::table.filter(access_rules::id.eq(s.rule_id)))
        .set(access_rules::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(
        s.resolve(hash).await.unwrap_err(),
        "access rule no longer grants sftp"
    );
}

#[tokio::test]
async fn attack_rule_expired_after_issuance_is_rejected() {
    // The rule's own validity is in neither clock: it is evaluated at
    // the resolution.
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    let mut conn = s.pool.get().await.unwrap();
    diesel::update(access_rules::table.filter(access_rules::id.eq(s.rule_id)))
        .set(access_rules::valid_until.eq(Some(Utc::now() - Duration::seconds(5))))
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(
        s.resolve(hash).await.unwrap_err(),
        "access rule no longer grants sftp"
    );
}

#[tokio::test]
async fn attack_approval_revoked_after_issuance_is_rejected() {
    let s = Scenario::with_rule(RuleSpec {
        require_approval: true,
        ..RuleSpec::default()
    })
    .await;
    let expiry = Utc::now() + Duration::hours(1);
    let approval = insert_approval(&s.pool, s.user_id, s.asset_id, "sftp", expiry, None).await;
    let (hash, _) = s.issue().await;
    assert!(s.resolve(hash).await.is_ok());

    let mut conn = s.pool.get().await.unwrap();
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(approval)))
        .set(proxy_sessions::status.eq("revoked"))
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(
        s.resolve(hash).await.unwrap_err(),
        "approval no longer valid"
    );
}

#[tokio::test]
async fn attack_owner_disabled_after_issuance_is_rejected() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    let mut conn = s.pool.get().await.unwrap();
    diesel::update(users::table.filter(users::id.eq(s.user_id)))
        .set(users::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(s.resolve(hash).await.unwrap_err(), "owner inactive");
}

#[tokio::test]
async fn attack_host_key_unpinned_after_issuance_is_rejected() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    let mut conn = s.pool.get().await.unwrap();
    diesel::update(assets::table.filter(assets::id.eq(s.asset_id)))
        .set(assets::connection_config.eq(serde_json::json!({
            "ssh_host_key": HOST_KEY,
            "ssh_host_key_mismatch": true,
        })))
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(
        s.resolve(hash).await.unwrap_err(),
        "asset has no pinned host key"
    );
}

#[tokio::test]
async fn attack_resolution_flood_is_slowed() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    // A fixed instant at the start of a minute, inside the window.
    let now = Utc::now();
    let minute_start =
        DateTime::from_timestamp(now.timestamp().div_euclid(60) * 60 + 60, 0).unwrap();
    for n in 0..MAX_RESOLUTIONS_PER_MINUTE {
        assert!(
            s.resolve_at(hash, CLIENT_IP, minute_start).await.is_ok(),
            "resolution {n} refused"
        );
    }
    assert_eq!(
        s.resolve_at(hash, CLIENT_IP, minute_start)
            .await
            .unwrap_err(),
        "too many resolutions this minute"
    );
    // The next minute admits again.
    let next = minute_start + Duration::seconds(60);
    assert!(s.resolve_at(hash, CLIENT_IP, next).await.is_ok());
}

#[tokio::test]
async fn resolution_deadline_follows_the_rule_duration() {
    let s = Scenario::with_rule(RuleSpec {
        max_session_duration: Some(600),
        ..RuleSpec::default()
    })
    .await;
    let (hash, _) = s.issue().await;
    let now = Utc::now();
    let resolution = s.resolve_at(hash, CLIENT_IP, now).await.unwrap();
    assert_eq!(resolution.connection_deadline, Some(now.timestamp() + 600));
}

#[tokio::test]
async fn resolution_without_duration_has_no_deadline() {
    let s = Scenario::new().await;
    let (hash, _) = s.issue().await;
    let resolution = s.resolve(hash).await.unwrap();
    assert_eq!(resolution.connection_deadline, None);
}

#[tokio::test]
async fn resolution_deadline_under_approval_uses_the_approver_duration() {
    let s = Scenario::with_rule(RuleSpec {
        require_approval: true,
        max_session_duration: Some(7200),
        ..RuleSpec::default()
    })
    .await;
    let expiry = Utc::now() + Duration::hours(4);
    insert_approval(&s.pool, s.user_id, s.asset_id, "sftp", expiry, Some(300)).await;
    let (hash, _) = s.issue().await;
    let now = Utc::now();
    let resolution = s.resolve_at(hash, CLIENT_IP, now).await.unwrap();
    assert_eq!(resolution.connection_deadline, Some(now.timestamp() + 300));
}

// =====================================================================
// Revocation and address list
// =====================================================================

#[tokio::test]
async fn revoke_is_true_once_then_false() {
    let s = Scenario::new().await;
    let (_, mandate_uuid) = s.issue().await;
    let (_, supervisor_uuid) = insert_user(&s.pool).await;
    let mut conn = s.pool.get().await.unwrap();
    let first = handle_revoke(
        &mut conn,
        &mandate_uuid.to_string(),
        &supervisor_uuid.to_string(),
        REVOKE_REASON_SUPERVISOR,
        Utc::now(),
    )
    .await;
    assert!(matches!(
        first,
        AccessResponse::SftpMandateRevoked { revoked: true }
    ));
    let second = handle_revoke(
        &mut conn,
        &mandate_uuid.to_string(),
        &supervisor_uuid.to_string(),
        REVOKE_REASON_SUPERVISOR,
        Utc::now(),
    )
    .await;
    assert!(matches!(
        second,
        AccessResponse::SftpMandateRevoked { revoked: false }
    ));

    let (reason, by): (Option<String>, Option<i32>) = sftp_mandates::table
        .filter(sftp_mandates::uuid.eq(mandate_uuid))
        .select((sftp_mandates::revoke_reason, sftp_mandates::revoked_by_id))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(reason.as_deref(), Some("supervisor"));
    assert!(by.is_some());
}

#[tokio::test]
async fn revoke_refuses_what_it_cannot_attribute() {
    let s = Scenario::new().await;
    let (hash, mandate_uuid) = s.issue().await;
    let mandate = mandate_uuid.to_string();
    let owner = s.user_uuid.to_string();
    let stranger = Uuid::new_v4().to_string();
    let cases: [(&str, &str, &str); 6] = [
        ("not-a-uuid", &owner, REVOKE_REASON_OWNER),
        (&mandate, "not-a-uuid", REVOKE_REASON_OWNER),
        (&mandate, &stranger, REVOKE_REASON_OWNER),
        (&mandate, &owner, "superseded"),
        (&mandate, &owner, ""),
        (&mandate, &owner, "because"),
    ];
    for (m, actor, reason) in cases {
        let mut conn = s.pool.get().await.unwrap();
        let resp = handle_revoke(&mut conn, m, actor, reason, Utc::now()).await;
        assert!(
            matches!(resp, AccessResponse::SftpMandateRevoked { revoked: false }),
            "({m}, {actor}, {reason})"
        );
    }
    // The mandate is still live.
    assert!(s.resolve(hash).await.is_ok());
}

#[tokio::test]
async fn revoke_by_policy_works_for_an_account_just_disabled() {
    // The account is disabled, then its mandates are revoked in its
    // name: the revocation must not depend on the account being active.
    let s = Scenario::new().await;
    let (hash, mandate_uuid) = s.issue().await;
    let mut conn = s.pool.get().await.unwrap();
    diesel::update(users::table.filter(users::id.eq(s.user_id)))
        .set(users::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    let as_owner = handle_revoke(
        &mut conn,
        &mandate_uuid.to_string(),
        &s.user_uuid.to_string(),
        REVOKE_REASON_OWNER,
        Utc::now(),
    )
    .await;
    assert!(
        matches!(
            as_owner,
            AccessResponse::SftpMandateRevoked { revoked: false }
        ),
        "a disabled account revokes nothing as a person"
    );
    let by_policy = handle_revoke(
        &mut conn,
        &mandate_uuid.to_string(),
        &s.user_uuid.to_string(),
        shared::sftp_mandate::REVOKE_REASON_POLICY,
        Utc::now(),
    )
    .await;
    assert!(matches!(
        by_policy,
        AccessResponse::SftpMandateRevoked { revoked: true }
    ));
    let (reason, by): (Option<String>, Option<i32>) = sftp_mandates::table
        .filter(sftp_mandates::uuid.eq(mandate_uuid))
        .select((sftp_mandates::revoke_reason, sftp_mandates::revoked_by_id))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(reason.as_deref(), Some("policy"));
    assert_eq!(by, None);
    drop(conn);
    assert!(s.resolve(hash).await.is_err());
}

async fn listed(pool: &DbPool, now: DateTime<Utc>) -> Vec<SftpMandateAddress> {
    let mut conn = pool.get().await.unwrap();
    match handle_list_addresses(&mut conn, now).await {
        AccessResponse::SftpMandateAddresses { entries } => entries,
        other => panic!("expected SftpMandateAddresses, got {other:?}"),
    }
}

#[tokio::test]
async fn address_list_holds_live_mandates_only() {
    let s = Scenario::new().await;
    let (_, mandate_uuid) = s.issue().await;
    let id = mandate_uuid.to_string();

    let now = Utc::now();
    let entry = listed(&s.pool, now)
        .await
        .into_iter()
        .find(|e| e.mandate_uuid == id)
        .expect("live mandate listed");
    assert_eq!(entry.ip, CLIENT_IP);
    assert!(entry.window_ends_at > now.timestamp());

    // After the window: absent.
    let later = now + Duration::minutes(16);
    assert!(
        !listed(&s.pool, later)
            .await
            .iter()
            .any(|e| e.mandate_uuid == id)
    );

    // Revoked: absent.
    let mut conn = s.pool.get().await.unwrap();
    handle_revoke(
        &mut conn,
        &id,
        &s.user_uuid.to_string(),
        REVOKE_REASON_OWNER,
        now,
    )
    .await;
    drop(conn);
    assert!(
        !listed(&s.pool, now)
            .await
            .iter()
            .any(|e| e.mandate_uuid == id)
    );
}

// =====================================================================
// Dispatch
// =====================================================================

#[tokio::test]
async fn dispatch_issues_and_revokes_but_never_resolves() {
    let s = Scenario::new().await;
    let (_, hash) = new_secret();
    let issued = handle_access_request(
        &s.pool,
        AccessRequest::IssueSftpMandate {
            user_uuid: s.user_uuid.to_string(),
            asset_uuid: s.asset_uuid.to_string(),
            secret_hash: hash,
            secret_prefix: "vbs_0a1b".into(),
            client_ip: CLIENT_IP.into(),
            issued_from: SftpIssuedFrom::AssetList,
            parent_session_id: None,
        },
    )
    .await;
    let AccessResponse::SftpMandateIssued { mandate_uuid, .. } = issued else {
        panic!("dispatch did not issue: {issued:?}");
    };

    // The generic dispatch holds no token key: a resolution that reaches
    // it is a routing bug and is refused.
    let resolved = handle_access_request(
        &s.pool,
        AccessRequest::ResolveSftpMandate {
            secret_hash: hash,
            peer_ip: CLIENT_IP.into(),
        },
    )
    .await;
    assert!(matches!(resolved, AccessResponse::SftpMandateRefused));

    let listed = handle_access_request(&s.pool, AccessRequest::ListSftpMandateAddresses).await;
    let AccessResponse::SftpMandateAddresses { entries } = listed else {
        panic!("dispatch did not list");
    };
    assert!(entries.iter().any(|e| e.mandate_uuid == mandate_uuid));

    let revoked = handle_access_request(
        &s.pool,
        AccessRequest::RevokeSftpMandate {
            mandate_uuid,
            revoked_by_uuid: s.user_uuid.to_string(),
            reason: REVOKE_REASON_OWNER.into(),
        },
    )
    .await;
    assert!(matches!(
        revoked,
        AccessResponse::SftpMandateRevoked { revoked: true }
    ));
}

#[tokio::test]
async fn handle_resolve_answers_the_fieldless_refusal() {
    let s = Scenario::new().await;
    let (_, unknown) = new_secret();
    let resp = handle_resolve(&s.pool, &s.key, unknown, CLIENT_IP).await;
    assert!(matches!(resp, AccessResponse::SftpMandateRefused));
}

// =====================================================================
// End to end: issuance, resolution, token accepted by the verifiers
// =====================================================================

#[tokio::test]
async fn e2e_issue_resolve_and_verify_the_token() {
    let s = Scenario::with_rule(RuleSpec {
        max_session_duration: Some(1800),
        ..RuleSpec::default()
    })
    .await;
    let (hash, mandate_uuid) = s.issue().await;

    let resp = handle_resolve(&s.pool, &s.key, hash, CLIENT_IP).await;
    let AccessResponse::SftpMandateResolved(resolution) = resp else {
        panic!("resolution refused");
    };
    assert_eq!(resolution.mandate_uuid, mandate_uuid.to_string());
    assert_eq!(resolution.user_uuid, s.user_uuid.to_string());
    assert_eq!(resolution.asset_uuid, s.asset_uuid.to_string());
    assert_eq!(resolution.asset_port, 22);
    assert!(resolution.asset_host.ends_with(".contoso.com"));
    assert_eq!(resolution.username, "deploy");
    assert_eq!(resolution.auth_type, "password");
    // The ciphertext is forwarded as stored.
    assert_eq!(
        resolution.password_ciphertext.as_deref(),
        Some("v1:ciphertext-of-the-password")
    );
    assert_eq!(resolution.private_key_ciphertext, None);
    assert_eq!(resolution.expected_host_key.as_deref(), Some(HOST_KEY));
    assert!(resolution.connection_deadline.is_some());

    // The supervisor's broker and the proxy's gate both accept it.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    SessionToken::verify_bytes(
        &resolution.session_token,
        &s.key.verifying_key(),
        now,
        &Verifier::Supervisor {
            host: resolution.asset_host.clone(),
            port: resolution.asset_port,
            target_service: Service::ProxySsh.as_token_discriminant(),
            session_id: resolution.session_id.clone(),
        },
    )
    .expect("supervisor verifier accepts the token");
    SessionToken::verify_bytes(
        &resolution.session_token,
        &s.key.verifying_key(),
        now,
        &Verifier::Proxy {
            user_uuid: resolution.user_uuid.clone(),
            asset_uuid: resolution.asset_uuid.clone(),
            protocol: PROTOCOL_SFTP.to_string(),
            session_id: resolution.session_id.clone(),
        },
    )
    .expect("proxy verifier accepts the token");
    // It is a token for `sftp`, not for a terminal.
    assert!(
        SessionToken::verify_bytes(
            &resolution.session_token,
            &s.key.verifying_key(),
            now,
            &Verifier::Proxy {
                user_uuid: resolution.user_uuid.clone(),
                asset_uuid: resolution.asset_uuid.clone(),
                protocol: "ssh".to_string(),
                session_id: resolution.session_id.clone(),
            },
        )
        .is_err()
    );
    // Another key does not verify it.
    assert!(
        SessionToken::verify_bytes(
            &resolution.session_token,
            &TokenIssuerKey::generate().expect("random").verifying_key(),
            now,
            &Verifier::Supervisor {
                host: resolution.asset_host.clone(),
                port: resolution.asset_port,
                target_service: Service::ProxySsh.as_token_discriminant(),
                session_id: resolution.session_id.clone(),
            },
        )
        .is_err()
    );

    // The session row exists, typed and tied to the mandate.
    let mut conn = s.pool.get().await.unwrap();
    type Row = (
        String,
        String,
        i32,
        i32,
        bool,
        Option<i32>,
        IpNetwork,
        Option<i32>,
    );
    let (session_type, status, user_id, asset_id, recorded, mandate_id, ip, duration): Row =
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(Uuid::parse_str(&resolution.session_id).unwrap()))
            .select((
                proxy_sessions::session_type,
                proxy_sessions::status,
                proxy_sessions::user_id,
                proxy_sessions::asset_id,
                proxy_sessions::is_recorded,
                proxy_sessions::sftp_mandate_id,
                proxy_sessions::client_ip,
                proxy_sessions::max_session_duration,
            ))
            .first(&mut conn)
            .await
            .unwrap();
    assert_eq!(session_type, "sftp");
    assert_eq!(status, "connecting");
    assert_eq!(user_id, s.user_id);
    assert_eq!(asset_id, s.asset_id);
    assert!(recorded);
    assert_eq!(ip.ip().to_string(), CLIENT_IP);
    assert_eq!(duration, Some(1800));
    let (stored_mandate_id, last_used): (i32, Option<DateTime<Utc>>) = sftp_mandates::table
        .filter(sftp_mandates::uuid.eq(mandate_uuid))
        .select((sftp_mandates::id, sftp_mandates::last_used_at))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(mandate_id, Some(stored_mandate_id));
    assert!(last_used.is_some());
}

#[tokio::test]
async fn e2e_key_authentication_material_is_forwarded_as_ciphertext() {
    let pool = pool();
    let (user_id, user_uuid) = insert_user(&pool).await;
    let (asset_id, asset_uuid) = insert_asset(
        &pool,
        "ssh",
        serde_json::json!({
            "auth_type": "ssh_key",
            "private_key": "v1:ciphertext-of-the-key",
            "passphrase": "v1:ciphertext-of-the-passphrase",
            "ssh_host_key": HOST_KEY,
        }),
    )
    .await;
    link_rule(&pool, user_id, Some(asset_id), RuleSpec::default()).await;
    let (_, hash) = new_secret();
    assert!(matches!(
        issue_for(&pool, user_uuid, asset_uuid, hash, Utc::now()).await,
        AccessResponse::SftpMandateIssued { .. }
    ));
    let key = TokenIssuerKey::generate().expect("random");
    let mut conn = pool.get().await.unwrap();
    let resolution = resolve(&mut conn, &key, hash, CLIENT_IP, Utc::now())
        .await
        .unwrap();
    assert_eq!(resolution.auth_type, "ssh_key");
    assert_eq!(resolution.password_ciphertext, None);
    assert_eq!(
        resolution.private_key_ciphertext.as_deref(),
        Some("v1:ciphertext-of-the-key")
    );
    assert_eq!(
        resolution.passphrase_ciphertext.as_deref(),
        Some("v1:ciphertext-of-the-passphrase")
    );
}

// =====================================================================
// Battle
// =====================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_concurrent_resolutions_each_get_a_session_and_a_token() {
    let mut s = Scenario::new().await;
    s.pool = pool_sized(8);
    let (hash, _) = s.issue().await;
    let s = std::sync::Arc::new(s);

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move { s.resolve(hash).await }));
    }
    let mut sessions = std::collections::HashSet::new();
    let mut tokens = std::collections::HashSet::new();
    for task in tasks {
        let resolution = task.await.unwrap().expect("resolution accepted");
        assert!(sessions.insert(resolution.session_id.clone()));
        assert!(tokens.insert(resolution.session_token.clone()));
    }
    assert_eq!(sessions.len(), 8);

    let mut conn = s.pool.get().await.unwrap();
    let ids: Vec<Uuid> = sessions
        .iter()
        .map(|t| Uuid::parse_str(t).unwrap())
        .collect();
    let rows: i64 = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq_any(&ids))
        .filter(proxy_sessions::session_type.eq("sftp"))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(rows, 8);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_concurrent_issuances_leave_one_live_mandate() {
    let mut s = Scenario::new().await;
    s.pool = pool_sized(8);
    let s = std::sync::Arc::new(s);

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            let (_, hash) = new_secret();
            s.issue_at(hash, Utc::now()).await
        }));
    }
    for task in tasks {
        assert!(matches!(
            task.await.unwrap(),
            AccessResponse::SftpMandateIssued { .. }
        ));
    }

    let mut conn = s.pool.get().await.unwrap();
    let live: i64 = sftp_mandates::table
        .filter(sftp_mandates::user_id.eq(s.user_id))
        .filter(sftp_mandates::asset_id.eq(s.asset_id))
        .filter(sftp_mandates::revoked_at.is_null())
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(live, 1);
    let total: i64 = sftp_mandates::table
        .filter(sftp_mandates::user_id.eq(s.user_id))
        .filter(sftp_mandates::asset_id.eq(s.asset_id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(total, 8);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_concurrent_issue_and_revoke_never_leave_a_half_revoked_row() {
    let mut s = Scenario::new().await;
    s.pool = pool_sized(8);
    let (_, first) = s.issue().await;
    let s = std::sync::Arc::new(s);

    let mut tasks = Vec::new();
    for n in 0..8 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            if n % 2 == 0 {
                let (_, hash) = new_secret();
                s.issue_at(hash, Utc::now()).await;
            } else {
                let mut conn = s.pool.get().await.unwrap();
                handle_revoke(
                    &mut conn,
                    &first.to_string(),
                    &s.user_uuid.to_string(),
                    REVOKE_REASON_OWNER,
                    Utc::now(),
                )
                .await;
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }

    let mut conn = s.pool.get().await.unwrap();
    let rows: Vec<(Option<DateTime<Utc>>, Option<String>)> = sftp_mandates::table
        .filter(sftp_mandates::user_id.eq(s.user_id))
        .filter(sftp_mandates::asset_id.eq(s.asset_id))
        .select((sftp_mandates::revoked_at, sftp_mandates::revoke_reason))
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(rows.len(), 5);
    for (revoked_at, reason) in &rows {
        assert_eq!(revoked_at.is_some(), reason.is_some());
    }
    assert_eq!(rows.iter().filter(|(r, _)| r.is_none()).count(), 1);
    // The first mandate was revoked exactly once, by one of the two paths.
    let (reason,): (Option<String>,) = sftp_mandates::table
        .filter(sftp_mandates::uuid.eq(first))
        .select((sftp_mandates::revoke_reason,))
        .first(&mut conn)
        .await
        .unwrap();
    assert!(matches!(reason.as_deref(), Some("owner" | "superseded")));
}
