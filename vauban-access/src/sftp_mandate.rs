//! SFTP mandates: issue, resolve, revoke, list addresses.
//!
//! A mandate is the bearer secret an SFTP client presents to the sshd of
//! vauban-proxy-ssh. vauban-access is the only writer of `sftp_mandates`
//! and the only place where a mandate becomes a target:
//!
//! - `IssueSftpMandate` (vauban-web): the access rule is evaluated for
//!   the protocol `sftp`, an approval is demanded when the rule asks for
//!   one, the previous mandate of the pair is replaced.
//! - `ResolveSftpMandate` (vauban-proxy-ssh): the hash names a row, the
//!   row names the user and the asset. Every condition of the issuance is
//!   evaluated again. On success a `proxy_sessions` row is inserted and a
//!   one-shot session token is minted.
//!
//! Two clocks (see the technical document):
//!
//! - the opening window bounds *new* connections; it never exceeds the
//!   issuance plus `max_mandate_minutes`;
//! - the connection deadline bounds an *open* connection, like a
//!   terminal session.
//!
//! The rule's own validity (`valid_from`, `valid_until`) is not stored in
//! either clock: it is evaluated at every resolution and by the periodic
//! recheck of the proxy, through `CheckAccessByUuid`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Duration, Utc};
use diesel::OptionalExtension;
use diesel::prelude::*;
use diesel_async::AsyncConnection;
use diesel_async::RunQueryDsl;
use diesel_async::scoped_futures::ScopedFutureExt;
use ipnetwork::IpNetwork;
use shared::access_guard::PROTOCOL_SFTP;
use shared::messages::{
    AccessCheckResult, AccessResponse, Service, SftpIssuedFrom, SftpMandateAddress,
    SftpMandateDenial, SftpMandateResolution,
};
use shared::session_token::{SessionToken, SessionTokenParams, TokenIssuerKey};
use shared::sftp_mandate::{
    DISPLAY_PREFIX_LEN, REVOKE_REASON_SUPERSEDED, SECRET_PREFIX, SecretHash,
    is_requestable_revoke_reason, parse_canonical_ip,
};
use tracing::{info, warn};
use uuid::Uuid;

use crate::db::{DbConnection, DbPool};
use crate::handlers::handle_check_access_by_uuid;
use crate::schema::{assets, proxy_sessions, sftp_mandates, users};

/// Environment variable set by the supervisor from
/// `[ssh.sftp].max_mandate_minutes`.
pub const MAX_MANDATE_MINUTES_ENV: &str = shared::sftp_mandate::env::MAX_MANDATE_MINUTES;

/// Opening window when the variable is absent or unreadable.
pub const DEFAULT_MAX_MANDATE_MINUTES: i64 =
    shared::sftp_mandate::DEFAULT_MAX_MANDATE_MINUTES as i64;

/// Largest opening window the configuration may ask for (one day).
pub const MAX_MANDATE_MINUTES_CEILING: i64 =
    shared::sftp_mandate::MAX_MANDATE_MINUTES_CEILING as i64;

/// Resolutions accepted per mandate and per minute. A proxy that asks in
/// a loop is slowed down; a client reconnecting by hand never gets near.
pub const MAX_RESOLUTIONS_PER_MINUTE: u32 = 20;

/// Mandates the resolution counter remembers at once.
pub const RESOLUTION_COUNTER_CAPACITY: usize = 4096;

/// Largest answer to `ListSftpMandateAddresses`.
pub const MAX_LISTED_ADDRESSES: i64 = 10_000;

/// Asset type a mandate may target.
const ASSET_TYPE_SSH: &str = "ssh";

/// Opening window in minutes, from the environment.
pub fn max_mandate_minutes() -> i64 {
    max_mandate_minutes_from(std::env::var(MAX_MANDATE_MINUTES_ENV).ok().as_deref())
}

/// Parse the configured opening window. Anything that is not an integer
/// between one minute and one day gives the default: the supervisor has
/// already refused such a value, this is the second line.
pub fn max_mandate_minutes_from(raw: Option<&str>) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|m| (1..=MAX_MANDATE_MINUTES_CEILING).contains(m))
        .unwrap_or(DEFAULT_MAX_MANDATE_MINUTES)
}

/// End of the opening window.
///
/// `min(issued + max_minutes, approval expiry)`. `None` when the result
/// is not strictly after the issuance: there is no window to open.
pub fn opening_window_end(
    issued_at: DateTime<Utc>,
    max_minutes: i64,
    approval_expires_at: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    let minutes = max_minutes.clamp(1, MAX_MANDATE_MINUTES_CEILING);
    let by_config = issued_at.checked_add_signed(Duration::minutes(minutes))?;
    let end = match approval_expires_at {
        Some(expiry) => by_config.min(expiry),
        None => by_config,
    };
    (end > issued_at).then_some(end)
}

/// Deadline of a connection opened at `opened_at`.
///
/// `min(opened + max session duration, approval expiry)`; absent when
/// neither term exists, as for a terminal under a rule without duration.
pub fn connection_deadline(
    opened_at: DateTime<Utc>,
    max_session_duration: Option<i32>,
    approval_expires_at: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    let by_duration = max_session_duration
        .filter(|d| *d > 0)
        .and_then(|d| opened_at.checked_add_signed(Duration::seconds(i64::from(d))));
    match (by_duration, approval_expires_at) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// A valid approval of the protocol `sftp`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SftpApproval {
    expires_at: Option<DateTime<Utc>>,
    max_session_duration: Option<i32>,
}

/// The live approval of `user_id` on `asset_id` **for SFTP**.
///
/// The filter on `session_type` is the point: an approval granted for a
/// terminal says nothing about file transfer. A database error is no
/// approval (fail-closed).
async fn find_sftp_approval(
    conn: &mut DbConnection,
    user_id: i32,
    asset_id: i32,
    now: DateTime<Utc>,
) -> Option<SftpApproval> {
    proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::session_type.eq(PROTOCOL_SFTP))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .order(proxy_sessions::approved_at.desc())
        .select((
            proxy_sessions::expires_at,
            proxy_sessions::max_session_duration,
        ))
        .first::<(Option<DateTime<Utc>>, Option<i32>)>(conn)
        .await
        .ok()
        .map(|(expires_at, max_session_duration)| SftpApproval {
            expires_at,
            max_session_duration,
        })
}

/// What the target row must provide before a mandate may point at it.
struct TargetAsset {
    id: i32,
    hostname: String,
    port: u16,
    username: String,
    config: serde_json::Value,
}

/// Why an asset cannot be the target of a mandate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetRefusal {
    Unknown,
    NotSsh,
    NoPinnedHostKey,
}

fn config_text(config: &serde_json::Value, key: &str) -> Option<String> {
    config
        .get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// The pinned host key, absent when the asset has none or when a
/// previous connection recorded a mismatch.
fn pinned_host_key(config: &serde_json::Value) -> Option<String> {
    let mismatch = config
        .get("ssh_host_key_mismatch")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if mismatch {
        return None;
    }
    config_text(config, "ssh_host_key")
}

async fn load_target(
    conn: &mut DbConnection,
    asset_uuid: Uuid,
) -> Result<TargetAsset, TargetRefusal> {
    type Row = (i32, String, i32, String, String, serde_json::Value);
    let row: Option<Row> = assets::table
        .filter(assets::uuid.eq(asset_uuid))
        .filter(assets::is_deleted.eq(false))
        .select((
            assets::id,
            assets::hostname,
            assets::port,
            assets::asset_type,
            assets::connection_username,
            assets::connection_config,
        ))
        .first::<Row>(conn)
        .await
        .optional()
        .map_err(|e| {
            warn!(error = %e, "SFTP mandate: db error loading the asset");
            TargetRefusal::Unknown
        })?;
    let (id, hostname, port, asset_type, username, config) = row.ok_or(TargetRefusal::Unknown)?;
    if asset_type != ASSET_TYPE_SSH {
        return Err(TargetRefusal::NotSsh);
    }
    let port = u16::try_from(port).map_err(|_| TargetRefusal::Unknown)?;
    if port == 0 || hostname.is_empty() {
        return Err(TargetRefusal::Unknown);
    }
    if pinned_host_key(&config).is_none() {
        return Err(TargetRefusal::NoPinnedHostKey);
    }
    Ok(TargetAsset {
        id,
        hostname,
        port,
        username,
        config,
    })
}

/// The grant of the rule for `sftp`, with the approval when one is
/// required. `Err(true)` = an approval is missing; `Err(false)` = no rule.
struct Grant {
    max_session_duration: Option<i32>,
    approval_expires_at: Option<DateTime<Utc>>,
}

async fn evaluate_grant(
    conn: &mut DbConnection,
    user_id: i32,
    user_uuid: &str,
    asset_id: i32,
    asset_uuid: &str,
    now: DateTime<Utc>,
) -> Result<Grant, bool> {
    let check = handle_check_access_by_uuid(conn, user_uuid, asset_uuid, PROTOCOL_SFTP).await;
    let AccessResponse::AccessChecked(AccessCheckResult {
        allowed: true,
        require_approval,
        max_session_duration,
        ..
    }) = check
    else {
        return Err(false);
    };
    if !require_approval {
        return Ok(Grant {
            max_session_duration,
            approval_expires_at: None,
        });
    }
    match find_sftp_approval(conn, user_id, asset_id, now).await {
        Some(approval) => Ok(Grant {
            // The approver's duration wins over the rule's, as for a
            // terminal opened under an approval.
            max_session_duration: approval.max_session_duration.or(max_session_duration),
            approval_expires_at: approval.expires_at,
        }),
        None => Err(true),
    }
}

/// Fields of `AccessRequest::IssueSftpMandate`.
pub struct IssueParams<'a> {
    pub user_uuid: &'a str,
    pub asset_uuid: &'a str,
    pub secret_hash: [u8; 32],
    pub secret_prefix: &'a str,
    pub client_ip: &'a str,
    pub issued_from: SftpIssuedFrom,
    pub parent_session_id: Option<&'a str>,
}

fn denied(reason: SftpMandateDenial) -> AccessResponse {
    AccessResponse::SftpMandateDenied { reason }
}

/// The display prefix is the head of a secret: `vbs_` then hexadecimal.
/// Anything else is refused so that the column never holds free text.
fn is_valid_display_prefix(prefix: &str) -> bool {
    prefix.len() == DISPLAY_PREFIX_LEN
        && prefix.starts_with(SECRET_PREFIX)
        && prefix[SECRET_PREFIX.len()..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

async fn active_user_id(conn: &mut DbConnection, user_uuid: Uuid) -> Option<i32> {
    users::table
        .filter(users::uuid.eq(user_uuid))
        .filter(users::is_active.eq(true))
        .filter(users::is_deleted.eq(false))
        .select(users::id)
        .first::<i32>(conn)
        .await
        .ok()
}

/// `IssueSftpMandate`: create the mandate of a user for an asset.
///
/// vauban-web has already checked the session, the Casbin permission and
/// the TOTP code. Nothing of that is trusted here beyond the identity:
/// the asset is read again, the rule is evaluated for `sftp`.
pub async fn handle_issue(
    conn: &mut DbConnection,
    params: IssueParams<'_>,
    now: DateTime<Utc>,
    max_minutes: i64,
) -> AccessResponse {
    let (Ok(user_uuid), Ok(asset_uuid)) = (
        Uuid::parse_str(params.user_uuid),
        Uuid::parse_str(params.asset_uuid),
    ) else {
        return denied(SftpMandateDenial::BadRequest);
    };
    let Some(client_ip) = parse_canonical_ip(params.client_ip) else {
        return denied(SftpMandateDenial::BadRequest);
    };
    if !is_valid_display_prefix(params.secret_prefix) {
        return denied(SftpMandateDenial::BadRequest);
    }
    let parent_session_id = match params.parent_session_id {
        None => None,
        Some(text) => match Uuid::parse_str(text) {
            Ok(u) => Some(u),
            Err(_) => return denied(SftpMandateDenial::BadRequest),
        },
    };
    let secret_hash = SecretHash::from_bytes(params.secret_hash).to_hex();

    let Some(user_id) = active_user_id(conn, user_uuid).await else {
        info!(user_uuid = %user_uuid, "IssueSftpMandate denied: unknown or inactive user");
        return denied(SftpMandateDenial::NotAllowed);
    };
    let target = match load_target(conn, asset_uuid).await {
        Ok(t) => t,
        Err(TargetRefusal::NotSsh) => return denied(SftpMandateDenial::AssetNotSsh),
        Err(TargetRefusal::NoPinnedHostKey) => return denied(SftpMandateDenial::NoPinnedHostKey),
        // An unknown asset and an asset outside the rule read the same.
        Err(TargetRefusal::Unknown) => return denied(SftpMandateDenial::NotAllowed),
    };

    let grant = match evaluate_grant(
        conn,
        user_id,
        params.user_uuid,
        target.id,
        params.asset_uuid,
        now,
    )
    .await
    {
        Ok(g) => g,
        Err(true) => return denied(SftpMandateDenial::ApprovalRequired),
        Err(false) => return denied(SftpMandateDenial::NotAllowed),
    };

    let Some(window_ends_at) = opening_window_end(now, max_minutes, grant.approval_expires_at)
    else {
        return denied(SftpMandateDenial::ApprovalRequired);
    };

    let asset_id = target.id;
    let issued_from = params.issued_from.as_str();
    let secret_prefix = params.secret_prefix.to_string();
    let allowed_ip = IpNetwork::from(client_ip);
    let inserted: Result<Uuid, diesel::result::Error> = conn
        .transaction(|c| {
            async move {
                // One issuance at a time per (user, asset): without the
                // lock two concurrent issuances would each revoke the
                // old mandate and both leave a live one.
                diesel::sql_query("SELECT pg_advisory_xact_lock($1, $2)")
                    .bind::<diesel::sql_types::Integer, _>(user_id)
                    .bind::<diesel::sql_types::Integer, _>(asset_id)
                    .execute(c)
                    .await?;
                diesel::update(
                    sftp_mandates::table
                        .filter(sftp_mandates::user_id.eq(user_id))
                        .filter(sftp_mandates::asset_id.eq(asset_id))
                        .filter(sftp_mandates::revoked_at.is_null()),
                )
                .set((
                    sftp_mandates::revoked_at.eq(Some(now)),
                    sftp_mandates::revoke_reason.eq(Some(REVOKE_REASON_SUPERSEDED)),
                ))
                .execute(c)
                .await?;
                diesel::insert_into(sftp_mandates::table)
                    .values((
                        sftp_mandates::user_id.eq(user_id),
                        sftp_mandates::asset_id.eq(asset_id),
                        sftp_mandates::secret_hash.eq(secret_hash),
                        sftp_mandates::secret_prefix.eq(secret_prefix),
                        sftp_mandates::allowed_ip.eq(allowed_ip),
                        sftp_mandates::issued_at.eq(now),
                        sftp_mandates::window_ends_at.eq(window_ends_at),
                        sftp_mandates::issued_from.eq(issued_from),
                        sftp_mandates::parent_session_id.eq(parent_session_id),
                    ))
                    .returning(sftp_mandates::uuid)
                    .get_result::<Uuid>(c)
                    .await
            }
            .scope_boxed()
        })
        .await;

    match inserted {
        Ok(mandate_uuid) => {
            info!(
                mandate_uuid = %mandate_uuid,
                user_uuid = %user_uuid,
                asset_uuid = %asset_uuid,
                issued_from,
                "SFTP mandate issued"
            );
            AccessResponse::SftpMandateIssued {
                mandate_uuid: mandate_uuid.to_string(),
                window_ends_at: window_ends_at.timestamp(),
            }
        }
        Err(e) => {
            // A duplicate hash lands here too: the secret is 256 random
            // bits, a collision means the caller replayed an issuance.
            warn!(error = %e, "IssueSftpMandate: insert failed");
            denied(SftpMandateDenial::Internal)
        }
    }
}

// ---------------------------------------------------------------------
// Resolution counter
// ---------------------------------------------------------------------

/// Per-mandate count of resolutions in the current minute.
#[derive(Debug, Default)]
pub struct ResolutionCounter {
    /// mandate id -> (minute, count)
    entries: HashMap<i32, (i64, u32)>,
}

impl ResolutionCounter {
    /// Count one resolution of `mandate_id` at `now_unix`. `false` when
    /// the mandate has used its allowance for this minute, or when the
    /// table is full of mandates active in this very minute.
    pub fn admit(&mut self, mandate_id: i32, now_unix: i64) -> bool {
        let minute = now_unix.div_euclid(60);
        if let Some((seen_minute, count)) = self.entries.get_mut(&mandate_id) {
            if *seen_minute != minute {
                *seen_minute = minute;
                *count = 1;
                return true;
            }
            if *count >= MAX_RESOLUTIONS_PER_MINUTE {
                return false;
            }
            *count += 1;
            return true;
        }
        if self.entries.len() >= RESOLUTION_COUNTER_CAPACITY {
            self.entries.retain(|_, (m, _)| *m == minute);
            if self.entries.len() >= RESOLUTION_COUNTER_CAPACITY {
                return false;
            }
        }
        self.entries.insert(mandate_id, (minute, 1));
        true
    }

    /// Number of mandates remembered.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

static COUNTER: OnceLock<Mutex<ResolutionCounter>> = OnceLock::new();

fn admit_resolution(mandate_id: i32, now_unix: i64) -> bool {
    COUNTER
        .get_or_init(|| Mutex::new(ResolutionCounter::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .admit(mandate_id, now_unix)
}

// ---------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------

/// `ResolveSftpMandate`: turn the hash a client presented into a target.
///
/// Every refusal is the same fieldless answer; the cause goes to the log
/// of vauban-access only.
pub async fn handle_resolve(
    pool: &DbPool,
    key: &TokenIssuerKey,
    secret_hash: [u8; 32],
    peer_ip: &str,
) -> AccessResponse {
    let mut conn = match pool.get().await {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "ResolveSftpMandate: DB connection error, refuse");
            return AccessResponse::SftpMandateRefused;
        }
    };
    match resolve(&mut conn, key, secret_hash, peer_ip, Utc::now()).await {
        Ok(resolution) => AccessResponse::SftpMandateResolved(Box::new(resolution)),
        Err(cause) => {
            info!(cause, "ResolveSftpMandate refused");
            AccessResponse::SftpMandateRefused
        }
    }
}

/// The resolution itself, with the clock as a parameter. The error is a
/// log label, never sent to the caller.
pub(crate) async fn resolve(
    conn: &mut DbConnection,
    key: &TokenIssuerKey,
    secret_hash: [u8; 32],
    peer_ip: &str,
    now: DateTime<Utc>,
) -> Result<SftpMandateResolution, &'static str> {
    let peer: IpAddr = parse_canonical_ip(peer_ip).ok_or("peer address unreadable")?;
    let presented = SecretHash::from_bytes(secret_hash);

    type MandateRow = (
        i32,
        Uuid,
        i32,
        i32,
        String,
        IpNetwork,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    );
    let row: Option<MandateRow> = sftp_mandates::table
        .filter(sftp_mandates::secret_hash.eq(presented.to_hex()))
        .select((
            sftp_mandates::id,
            sftp_mandates::uuid,
            sftp_mandates::user_id,
            sftp_mandates::asset_id,
            sftp_mandates::secret_hash,
            sftp_mandates::allowed_ip,
            sftp_mandates::window_ends_at,
            sftp_mandates::revoked_at,
        ))
        .first::<MandateRow>(conn)
        .await
        .optional()
        .map_err(|_| "db error loading the mandate")?;
    let (
        mandate_id,
        mandate_uuid,
        user_id,
        asset_id,
        stored_hash,
        allowed_ip,
        window_ends_at,
        revoked_at,
    ) = row.ok_or("unknown secret")?;

    // The index found the row; the comparison that decides is ours and
    // runs in constant time.
    let stored = SecretHash::from_hex(&stored_hash).ok_or("stored hash unreadable")?;
    if !stored.matches(&presented) {
        return Err("unknown secret");
    }
    if !admit_resolution(mandate_id, now.timestamp()) {
        return Err("too many resolutions this minute");
    }
    if revoked_at.is_some() {
        return Err("mandate revoked");
    }
    if now >= window_ends_at {
        return Err("opening window closed");
    }
    if !shared::sftp_mandate::same_address(allowed_ip.ip(), peer) {
        return Err("peer address differs from the issuance address");
    }

    let (user_uuid, user_active, user_deleted): (Uuid, bool, bool) = users::table
        .filter(users::id.eq(user_id))
        .select((users::uuid, users::is_active, users::is_deleted))
        .first(conn)
        .await
        .map_err(|_| "owner not found")?;
    if !user_active || user_deleted {
        return Err("owner inactive");
    }
    let asset_uuid: Uuid = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::uuid)
        .first(conn)
        .await
        .map_err(|_| "asset not found")?;
    let target = load_target(conn, asset_uuid).await.map_err(|r| match r {
        TargetRefusal::Unknown => "asset unavailable",
        TargetRefusal::NotSsh => "asset is not an SSH asset",
        TargetRefusal::NoPinnedHostKey => "asset has no pinned host key",
    })?;

    let user_uuid_text = user_uuid.to_string();
    let asset_uuid_text = asset_uuid.to_string();
    let grant = evaluate_grant(
        conn,
        user_id,
        &user_uuid_text,
        target.id,
        &asset_uuid_text,
        now,
    )
    .await
    .map_err(|missing_approval| {
        if missing_approval {
            "approval no longer valid"
        } else {
            "access rule no longer grants sftp"
        }
    })?;

    let deadline = connection_deadline(now, grant.max_session_duration, grant.approval_expires_at);
    if deadline.is_some_and(|d| d <= now) {
        return Err("connection deadline already past");
    }

    let session_uuid = Uuid::new_v4();
    let client_ip = IpNetwork::from(peer);
    let username = target.username.clone();
    let max_session_duration = grant.max_session_duration;
    conn.transaction(|c| {
        async move {
            diesel::insert_into(proxy_sessions::table)
                .values((
                    proxy_sessions::uuid.eq(session_uuid),
                    proxy_sessions::user_id.eq(user_id),
                    proxy_sessions::asset_id.eq(asset_id),
                    proxy_sessions::credential_id.eq("local"),
                    proxy_sessions::credential_username.eq(username),
                    proxy_sessions::session_type.eq(PROTOCOL_SFTP),
                    proxy_sessions::status.eq("connecting"),
                    proxy_sessions::client_ip.eq(client_ip),
                    proxy_sessions::is_recorded.eq(true),
                    proxy_sessions::bytes_sent.eq(0i64),
                    proxy_sessions::bytes_received.eq(0i64),
                    proxy_sessions::commands_count.eq(0i32),
                    proxy_sessions::metadata.eq(serde_json::json!({})),
                    proxy_sessions::max_session_duration.eq(max_session_duration),
                    proxy_sessions::expires_at.eq(deadline),
                    proxy_sessions::sftp_mandate_id.eq(Some(mandate_id)),
                ))
                .execute(c)
                .await?;
            diesel::update(sftp_mandates::table.filter(sftp_mandates::id.eq(mandate_id)))
                .set(sftp_mandates::last_used_at.eq(Some(now)))
                .execute(c)
                .await?;
            Ok::<(), diesel::result::Error>(())
        }
        .scope_boxed()
    })
    .await
    .map_err(|_| "session row insert failed")?;

    let token_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let token = SessionToken::mint_with_ttl(
        key,
        token_now,
        SessionTokenParams {
            session_id: session_uuid.to_string(),
            user_uuid: user_uuid_text.clone(),
            asset_uuid: asset_uuid_text.clone(),
            protocol: PROTOCOL_SFTP.to_string(),
            host: target.hostname.clone(),
            port: target.port,
            target_service: Service::ProxySsh,
        },
        None,
    );
    let session_token = token
        .and_then(|token| token.to_bytes())
        .map_err(|_| "token signing failed")?;

    let auth_type = config_text(&target.config, "auth_type").unwrap_or_else(|| "password".into());
    info!(
        mandate_uuid = %mandate_uuid,
        session_id = %session_uuid,
        user_uuid = %user_uuid,
        asset_uuid = %asset_uuid,
        "SFTP mandate resolved"
    );
    Ok(SftpMandateResolution {
        mandate_uuid: mandate_uuid.to_string(),
        session_id: session_uuid.to_string(),
        user_uuid: user_uuid_text,
        asset_uuid: asset_uuid_text,
        asset_host: target.hostname,
        asset_port: target.port,
        username: target.username,
        auth_type,
        password_ciphertext: config_text(&target.config, "password"),
        private_key_ciphertext: config_text(&target.config, "private_key"),
        passphrase_ciphertext: config_text(&target.config, "passphrase"),
        expected_host_key: pinned_host_key(&target.config),
        session_token,
        connection_deadline: deadline.map(|d| d.timestamp()),
    })
}

// ---------------------------------------------------------------------
// Revocation and address list
// ---------------------------------------------------------------------

/// `RevokeSftpMandate`: mark a live mandate revoked.
///
/// Whether the actor may revoke (owner, or `sessions:supervise`) is
/// decided by vauban-web, which holds the session. Here the reason must
/// be one a caller may give, and a person who revokes must be an active
/// account.
pub async fn handle_revoke(
    conn: &mut DbConnection,
    mandate_uuid: &str,
    revoked_by_uuid: &str,
    reason: &str,
    now: DateTime<Utc>,
) -> AccessResponse {
    let not_revoked = AccessResponse::SftpMandateRevoked { revoked: false };
    let (Ok(mandate_uuid), Ok(actor_uuid)) = (
        Uuid::parse_str(mandate_uuid),
        Uuid::parse_str(revoked_by_uuid),
    ) else {
        return not_revoked;
    };
    if !is_requestable_revoke_reason(reason) {
        warn!(reason, "RevokeSftpMandate: reason outside the closed set");
        return not_revoked;
    }
    // A person who revokes must be an active account. A revocation by
    // policy (account disabled, asset deleted) is the appliance acting:
    // the account it is attributed to may be the one just disabled.
    let actor_id = match active_user_id(conn, actor_uuid).await {
        Some(id) => Some(id),
        None if reason == shared::sftp_mandate::REVOKE_REASON_POLICY => None,
        None => return not_revoked,
    };
    let updated = diesel::update(
        sftp_mandates::table
            .filter(sftp_mandates::uuid.eq(mandate_uuid))
            .filter(sftp_mandates::revoked_at.is_null()),
    )
    .set((
        sftp_mandates::revoked_at.eq(Some(now)),
        sftp_mandates::revoked_by_id.eq(actor_id),
        sftp_mandates::revoke_reason.eq(Some(reason)),
    ))
    .execute(conn)
    .await;
    match updated {
        Ok(1) => {
            info!(mandate_uuid = %mandate_uuid, reason, "SFTP mandate revoked");
            AccessResponse::SftpMandateRevoked { revoked: true }
        }
        Ok(_) => not_revoked,
        Err(e) => {
            warn!(error = %e, "RevokeSftpMandate: update failed");
            not_revoked
        }
    }
}

/// `ListSftpMandateAddresses`: the addresses the listener answers to.
///
/// Read by the proxy when it starts. No hash leaves this function: the
/// proxy holds addresses at rest, never something a secret could be
/// checked against.
pub async fn handle_list_addresses(conn: &mut DbConnection, now: DateTime<Utc>) -> AccessResponse {
    let rows: Vec<(Uuid, IpNetwork, DateTime<Utc>)> = match sftp_mandates::table
        .filter(sftp_mandates::revoked_at.is_null())
        .filter(sftp_mandates::window_ends_at.gt(now))
        .order(sftp_mandates::window_ends_at.asc())
        .limit(MAX_LISTED_ADDRESSES)
        .select((
            sftp_mandates::uuid,
            sftp_mandates::allowed_ip,
            sftp_mandates::window_ends_at,
        ))
        .load(conn)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "ListSftpMandateAddresses: query failed, empty list");
            Vec::new()
        }
    };
    AccessResponse::SftpMandateAddresses {
        entries: rows
            .into_iter()
            .map(|(uuid, ip, window_ends_at)| SftpMandateAddress {
                mandate_uuid: uuid.to_string(),
                ip: shared::sftp_mandate::canonical_ip(ip.ip()).to_string(),
                window_ends_at: window_ends_at.timestamp(),
            })
            .collect(),
    }
}

#[cfg(test)]
#[path = "sftp_mandate_tests.rs"]
mod tests;
