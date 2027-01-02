//! SQL mandates: issuance, transport resolution, revocation and the
//! address list. vauban-access is the only writer of `db_mandates` and
//! `db_transports`.
//!
//! A mandate lets a developer keep the SQL client they already use.
//! vauban-web shows a secret once, after a TOTP step-up; the SSH tab
//! of the client presents it to the SQL listener. This service
//! receives the SHA3-256 of the secret, never the secret.
//!
//! Nothing vauban-web checked is trusted here beyond the identity of
//! the user. For each request this module reads again:
//!
//! - the account of the owner (active, not deleted);
//! - the asset (not deleted, a SQL asset of a served engine);
//! - its route, validated by the type the forms use, and its gateway
//!   when it has one (an SSH asset, not deleted, with an approved host
//!   key that still matches);
//! - the access rule **of the engine of the asset**, and the approval
//!   of that same engine when the rule asks for one.
//!
//! Two clocks: the mandate bounds the opening of new transports; a
//! transport has a deadline of its own, fixed when it opens. A channel
//! on a transport is one SQL connection: it is authorized on its own,
//! also after the opening window has closed, and never lives past its
//! transport.
//!
//! A resolution answers "refused" without a reason. The cause goes to
//! the log of this service only.

use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};

use chrono::{DateTime, Utc};
use diesel::OptionalExtension;
use diesel::prelude::*;
use diesel_async::AsyncConnection;
use diesel_async::RunQueryDsl;
use diesel_async::scoped_futures::ScopedFutureExt;
use ipnetwork::IpNetwork;
use shared::db_mandate::{
    Engine, REVOKE_REASON_SUPERSEDED, Route, SECRET_FORMAT, SecretHash, parse_canonical_ip,
    same_address,
};
use shared::messages::{
    AccessResponse, DbChannelResolution, DbCloseCause, DbGatewayAccess, DbMandateAddress,
    DbMandateDenial, DbRouteMode, DbTransportResolution, Service,
};
use shared::session_token::{SessionToken, SessionTokenParams, TokenIssuerKey, TokenRoute};
use tracing::{info, warn};
use uuid::Uuid;

use crate::db::DbConnection;
use crate::mandate::{ResolutionCounter, connection_deadline, minutes_from, revoke_actor};
use crate::mandate_grant::{self, Grant, NotGranted};
use crate::schema::{assets, db_mandates, db_transports, proxy_sessions, users};

/// Opening window when the variable is absent or unreadable.
pub const DEFAULT_MAX_MANDATE_MINUTES: i64 = shared::db_mandate::DEFAULT_MAX_MANDATE_MINUTES as i64;
/// Largest opening window the configuration may ask for (one day).
pub const MAX_MANDATE_MINUTES_CEILING: i64 = shared::db_mandate::MAX_MANDATE_MINUTES_CEILING as i64;
/// Transports per mandate when the variable is absent or unreadable.
pub const DEFAULT_MAX_TRANSPORTS: i64 =
    shared::db_mandate::DEFAULT_MAX_TRANSPORTS_PER_MANDATE as i64;
/// Largest number of transports per mandate the configuration may ask.
pub const MAX_TRANSPORTS_CEILING: i64 =
    shared::db_mandate::MAX_TRANSPORTS_PER_MANDATE_CEILING as i64;

/// Channels per transport when the variable is absent or unreadable.
pub const DEFAULT_MAX_CHANNELS: i64 = shared::db_mandate::DEFAULT_MAX_CHANNELS_PER_TRANSPORT as i64;
/// Largest number of channels per transport the configuration may ask.
pub const MAX_CHANNELS_CEILING: i64 = shared::db_mandate::MAX_CHANNELS_PER_TRANSPORT_CEILING as i64;

/// Largest answer to `ListDbMandateAddresses`.
pub const MAX_LISTED_ADDRESSES: i64 = 10_000;

/// Asset type a gateway must have.
const ASSET_TYPE_SSH: &str = "ssh";

/// Opening window in minutes, from the environment.
pub fn max_mandate_minutes() -> i64 {
    minutes_from(
        std::env::var(shared::db_mandate::env::MAX_MANDATE_MINUTES)
            .ok()
            .as_deref(),
        DEFAULT_MAX_MANDATE_MINUTES,
        MAX_MANDATE_MINUTES_CEILING,
    )
}

/// Transports one mandate may hold open at once, from the environment.
/// The same parser as for minutes: an integer between 1 and the
/// ceiling, or the default.
pub fn max_transports_per_mandate() -> i64 {
    minutes_from(
        std::env::var(shared::db_mandate::env::MAX_TRANSPORTS_PER_MANDATE)
            .ok()
            .as_deref(),
        DEFAULT_MAX_TRANSPORTS,
        MAX_TRANSPORTS_CEILING,
    )
}

/// SQL connections one transport may carry at once, from the
/// environment. The same parser: an integer between 1 and the ceiling,
/// or the default.
pub fn max_channels_per_transport() -> i64 {
    minutes_from(
        std::env::var(shared::db_mandate::env::MAX_CHANNELS_PER_TRANSPORT)
            .ok()
            .as_deref(),
        DEFAULT_MAX_CHANNELS,
        MAX_CHANNELS_CEILING,
    )
}

// ---------------------------------------------------------------------
// Target
// ---------------------------------------------------------------------

/// A SQL asset a mandate may point at, read from its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub id: i32,
    pub uuid: Uuid,
    pub engine: Engine,
    pub route: Route,
    pub route_revision: i32,
}

/// Why an asset cannot be the target of a mandate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetRefusal {
    /// Unknown or deleted. Reads like an asset outside the rule.
    Unknown,
    /// Not a SQL asset of a served engine.
    NotSql,
    /// The route cannot be used: its columns are not one of the three
    /// routes, or its gateway is not usable.
    RouteInvalid,
}

/// The gateway of a route must be an SSH asset, not deleted, with an
/// approved host key and no recorded mismatch. Pure, on what the row
/// holds.
pub(crate) fn gateway_is_usable(
    asset_type: &str,
    is_deleted: bool,
    config: &serde_json::Value,
) -> bool {
    let pinned = config
        .get("ssh_host_key")
        .and_then(|v| v.as_str())
        .is_some_and(|k| !k.trim().is_empty());
    let mismatch = config
        .get("ssh_host_key_mismatch")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    asset_type == ASSET_TYPE_SSH && !is_deleted && pinned && !mismatch
}

type AssetRow = (
    i32,
    Uuid,
    String,
    String,
    bool,
    Option<String>,
    Option<i32>,
    Option<String>,
    Option<i32>,
);

async fn load_asset_row(
    conn: &mut DbConnection,
    filter_uuid: Option<Uuid>,
    filter_id: Option<i32>,
) -> Result<Option<AssetRow>, diesel::result::Error> {
    let mut query = assets::table.into_boxed();
    if let Some(uuid) = filter_uuid {
        query = query.filter(assets::uuid.eq(uuid));
    }
    if let Some(id) = filter_id {
        query = query.filter(assets::id.eq(id));
    }
    query
        .select((
            assets::id,
            assets::uuid,
            assets::asset_type,
            assets::hostname,
            assets::is_deleted,
            assets::db_route_mode,
            assets::ssh_gateway_asset_id,
            assets::db_tls_server_name,
            assets::db_route_revision,
        ))
        .first::<AssetRow>(conn)
        .await
        .optional()
}

/// Read the asset and its gateway again and decide whether a mandate
/// may point at it. Exactly one of `asset_uuid` and `asset_id` is
/// given.
pub(crate) async fn load_target(
    conn: &mut DbConnection,
    asset_uuid: Option<Uuid>,
    asset_id: Option<i32>,
) -> Result<Target, TargetRefusal> {
    if asset_uuid.is_some() == asset_id.is_some() {
        return Err(TargetRefusal::Unknown);
    }
    let row = load_asset_row(conn, asset_uuid, asset_id)
        .await
        .map_err(|e| {
            warn!(error = %e, "SQL mandate: db error loading the asset");
            TargetRefusal::Unknown
        })?
        .ok_or(TargetRefusal::Unknown)?;
    let (id, uuid, asset_type, hostname, is_deleted, mode, gateway_id, tls_name, revision) = row;
    if is_deleted {
        return Err(TargetRefusal::Unknown);
    }
    let engine = Engine::from_protocol(&asset_type).ok_or(TargetRefusal::NotSql)?;
    let route = Route::from_columns(mode.as_deref(), &hostname, gateway_id, tls_name.as_deref())
        .map_err(|e| {
            warn!(asset_uuid = %uuid, error = %e, "SQL mandate: the stored route is not a route");
            TargetRefusal::RouteInvalid
        })?;
    let route_revision = revision
        .filter(|r| *r >= 1)
        .ok_or(TargetRefusal::RouteInvalid)?;
    if let Some(gateway_id) = route.gateway_asset_id() {
        let gateway: Option<(String, bool, serde_json::Value)> = assets::table
            .filter(assets::id.eq(gateway_id))
            .select((
                assets::asset_type,
                assets::is_deleted,
                assets::connection_config,
            ))
            .first(conn)
            .await
            .optional()
            .map_err(|e| {
                warn!(error = %e, "SQL mandate: db error loading the gateway");
                TargetRefusal::RouteInvalid
            })?;
        let usable = gateway
            .as_ref()
            .is_some_and(|(t, deleted, config)| gateway_is_usable(t, *deleted, config));
        if !usable {
            warn!(asset_uuid = %uuid, gateway_id, "SQL mandate: the gateway cannot be used");
            return Err(TargetRefusal::RouteInvalid);
        }
    }
    Ok(Target {
        id,
        uuid,
        engine,
        route,
        route_revision,
    })
}

// ---------------------------------------------------------------------
// Issuance
// ---------------------------------------------------------------------

/// Fields of `AccessRequest::IssueDbMandate`.
pub struct IssueParams<'a> {
    pub user_uuid: &'a str,
    pub asset_uuid: &'a str,
    pub secret_hash: [u8; 32],
    pub secret_prefix: &'a str,
    pub client_ip: &'a str,
}

fn denied(reason: DbMandateDenial) -> AccessResponse {
    AccessResponse::DbMandateDenied { reason }
}

/// `IssueDbMandate`: create the mandate of a user for a SQL asset.
///
/// vauban-web has already checked the session, the Casbin permission
/// and the TOTP code. Nothing of that is trusted here beyond the
/// identity: the asset and its route are read again, and the rule is
/// evaluated for the engine of the asset.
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
        return denied(DbMandateDenial::BadRequest);
    };
    let Some(client_ip) = parse_canonical_ip(params.client_ip) else {
        return denied(DbMandateDenial::BadRequest);
    };
    // The prefix of a SQL secret, and of no other family: a secret
    // drawn for SFTP cannot be registered as a SQL mandate.
    if !SECRET_FORMAT.is_valid_display_prefix(params.secret_prefix) {
        return denied(DbMandateDenial::BadRequest);
    }
    let secret_hash = SecretHash::from_bytes(params.secret_hash).to_hex();

    let Some(user_id) = mandate_grant::active_user_id(conn, user_uuid).await else {
        info!(user_uuid = %user_uuid, "IssueDbMandate denied: unknown or inactive user");
        return denied(DbMandateDenial::NotAllowed);
    };
    let target = match load_target(conn, Some(asset_uuid), None).await {
        Ok(t) => t,
        Err(TargetRefusal::NotSql) => return denied(DbMandateDenial::AssetNotSql),
        Err(TargetRefusal::RouteInvalid) => return denied(DbMandateDenial::RouteInvalid),
        // An unknown asset and an asset outside the rule read the same.
        Err(TargetRefusal::Unknown) => return denied(DbMandateDenial::NotAllowed),
    };
    let protocol = target.engine.protocol();

    let grant: Grant = match mandate_grant::evaluate(
        conn,
        user_id,
        params.user_uuid,
        target.id,
        params.asset_uuid,
        protocol,
        now,
    )
    .await
    {
        Ok(g) => g,
        Err(NotGranted::NeedsApproval) => return denied(DbMandateDenial::ApprovalRequired),
        Err(NotGranted::NoRule) => return denied(DbMandateDenial::NotAllowed),
        Err(NotGranted::Unread) => return denied(DbMandateDenial::Internal),
    };

    let Some(window_ends_at) = crate::mandate::opening_window_end(
        now,
        max_minutes,
        MAX_MANDATE_MINUTES_CEILING,
        grant.approval_expires_at,
    ) else {
        return denied(DbMandateDenial::ApprovalRequired);
    };

    let asset_id = target.id;
    let route_revision = target.route_revision;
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
                // The previous secret opens no new transport. The
                // transports it already opened are left alone: they
                // stay visible and revocable, within their own rights.
                diesel::update(
                    db_mandates::table
                        .filter(db_mandates::user_id.eq(user_id))
                        .filter(db_mandates::asset_id.eq(asset_id))
                        .filter(db_mandates::revoked_at.is_null()),
                )
                .set((
                    db_mandates::revoked_at.eq(Some(now)),
                    db_mandates::revoke_reason.eq(Some(REVOKE_REASON_SUPERSEDED)),
                ))
                .execute(c)
                .await?;
                diesel::insert_into(db_mandates::table)
                    .values((
                        db_mandates::user_id.eq(user_id),
                        db_mandates::asset_id.eq(asset_id),
                        db_mandates::protocol.eq(protocol),
                        db_mandates::route_revision.eq(route_revision),
                        db_mandates::secret_hash.eq(secret_hash),
                        db_mandates::secret_prefix.eq(secret_prefix),
                        db_mandates::allowed_ip.eq(allowed_ip),
                        db_mandates::issued_at.eq(now),
                        db_mandates::window_ends_at.eq(window_ends_at),
                    ))
                    .returning(db_mandates::uuid)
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
                protocol,
                "SQL mandate issued"
            );
            AccessResponse::DbMandateIssued {
                mandate_uuid: mandate_uuid.to_string(),
                window_ends_at: window_ends_at.timestamp(),
            }
        }
        Err(e) => {
            // A duplicate hash lands here too: the secret is 256 random
            // bits, a collision means the caller replayed an issuance.
            warn!(error = %e, "IssueDbMandate: insert failed");
            denied(DbMandateDenial::Internal)
        }
    }
}

// ---------------------------------------------------------------------
// Transport resolution
// ---------------------------------------------------------------------

/// The counter of this family: mandate ids are those of `db_mandates`.
static COUNTER: OnceLock<Mutex<ResolutionCounter>> = OnceLock::new();

fn admit_resolution(mandate_id: i32, now_unix: i64) -> bool {
    COUNTER
        .get_or_init(|| Mutex::new(ResolutionCounter::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .admit(mandate_id, now_unix)
}

/// `ResolveDbTransport`: turn the hash a client presented into one
/// authenticated transport.
///
/// Every refusal becomes the same fieldless answer at the call site;
/// the cause returned here is a log label, never sent to the caller.
/// The clock and the quota are parameters.
pub(crate) async fn resolve_transport(
    conn: &mut DbConnection,
    secret_hash: [u8; 32],
    peer_ip: &str,
    now: DateTime<Utc>,
    max_transports: i64,
) -> Result<DbTransportResolution, &'static str> {
    let peer: IpAddr = parse_canonical_ip(peer_ip).ok_or("peer address unreadable")?;
    let presented = SecretHash::from_bytes(secret_hash);

    type MandateRow = (
        i32,
        Uuid,
        i32,
        i32,
        String,
        i32,
        String,
        IpNetwork,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    );
    let row: Option<MandateRow> = db_mandates::table
        .filter(db_mandates::secret_hash.eq(presented.to_hex()))
        .select((
            db_mandates::id,
            db_mandates::uuid,
            db_mandates::user_id,
            db_mandates::asset_id,
            db_mandates::protocol,
            db_mandates::route_revision,
            db_mandates::secret_hash,
            db_mandates::allowed_ip,
            db_mandates::window_ends_at,
            db_mandates::revoked_at,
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
        protocol,
        mandate_revision,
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
    if !same_address(allowed_ip.ip(), peer) {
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
    let target = load_target(conn, None, Some(asset_id))
        .await
        .map_err(|r| match r {
            TargetRefusal::Unknown => "asset unavailable",
            TargetRefusal::NotSql => "asset is not a SQL asset",
            TargetRefusal::RouteInvalid => "route of the asset cannot be used",
        })?;
    // The engine the mandate was granted for, and the route it was
    // issued under. A change of either since then ends the mandate.
    if target.engine.protocol() != protocol {
        return Err("engine of the asset changed since the issuance");
    }
    if target.route_revision != mandate_revision {
        return Err("route of the asset changed since the issuance");
    }

    let user_uuid_text = user_uuid.to_string();
    let asset_uuid_text = target.uuid.to_string();
    let grant = mandate_grant::evaluate(
        conn,
        user_id,
        &user_uuid_text,
        target.id,
        &asset_uuid_text,
        &protocol,
        now,
    )
    .await
    .map_err(|why| match why {
        NotGranted::NeedsApproval => "approval no longer valid",
        NotGranted::NoRule => "access rule no longer grants this engine",
        NotGranted::Unread => "access could not be read",
    })?;

    let deadline = connection_deadline(now, grant.max_session_duration, grant.approval_expires_at);
    if deadline.is_some_and(|d| d <= now) {
        return Err("transport deadline already past");
    }

    let peer_net = IpNetwork::from(peer);
    let quota = max_transports.clamp(1, MAX_TRANSPORTS_CEILING);
    let protocol_for_row = protocol.clone();
    let inserted: Result<Option<Uuid>, diesel::result::Error> = conn
        .transaction(|c| {
            async move {
                // Count and insert under the lock of the mandate row:
                // two clients presenting the same secret at once cannot
                // both take the last place.
                let still_live: Option<Option<DateTime<Utc>>> = db_mandates::table
                    .filter(db_mandates::id.eq(mandate_id))
                    .select(db_mandates::revoked_at)
                    .for_update()
                    .first(c)
                    .await
                    .optional()?;
                // Revoked or deleted while this resolution was running.
                if still_live != Some(None) {
                    return Ok(None);
                }
                let open: i64 = db_transports::table
                    .filter(db_transports::mandate_id.eq(mandate_id))
                    .filter(db_transports::closed_at.is_null())
                    .count()
                    .get_result(c)
                    .await?;
                if open >= quota {
                    return Ok(None);
                }
                let transport_uuid: Uuid = diesel::insert_into(db_transports::table)
                    .values((
                        db_transports::mandate_id.eq(Some(mandate_id)),
                        db_transports::user_id.eq(user_id),
                        db_transports::asset_id.eq(asset_id),
                        db_transports::protocol.eq(protocol_for_row),
                        db_transports::route_revision.eq(mandate_revision),
                        db_transports::peer_ip.eq(peer_net),
                        db_transports::opened_at.eq(now),
                        db_transports::deadline_at.eq(deadline),
                    ))
                    .returning(db_transports::uuid)
                    .get_result(c)
                    .await?;
                diesel::update(db_mandates::table.filter(db_mandates::id.eq(mandate_id)))
                    .set(db_mandates::last_used_at.eq(Some(now)))
                    .execute(c)
                    .await?;
                Ok(Some(transport_uuid))
            }
            .scope_boxed()
        })
        .await;
    let transport_uuid = inserted
        .map_err(|_| "transport row insert failed")?
        .ok_or("mandate revoked meanwhile, or transport quota reached")?;

    info!(
        mandate_uuid = %mandate_uuid,
        transport_id = %transport_uuid,
        user_uuid = %user_uuid,
        asset_uuid = %target.uuid,
        "SQL transport resolved"
    );
    Ok(DbTransportResolution {
        mandate_uuid: mandate_uuid.to_string(),
        transport_id: transport_uuid.to_string(),
        user_uuid: user_uuid_text,
        asset_uuid: asset_uuid_text,
        protocol,
        transport_deadline: deadline.map(|d| d.timestamp()),
    })
}

// ---------------------------------------------------------------------
// Channel authorization
// ---------------------------------------------------------------------

/// A non-empty string of a `connection_config` document.
fn config_text(config: &serde_json::Value, key: &str) -> Option<String> {
    config
        .get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// The earlier of two optional deadlines.
fn earlier(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// What a new session row is made of.
struct NewSession {
    session_uuid: Uuid,
    transport_row_id: i32,
    mandate_id: i32,
    user_id: i32,
    asset_id: i32,
    protocol: String,
    role: String,
    peer_ip: IpNetwork,
    max_session_duration: Option<i32>,
    session_deadline: Option<DateTime<Utc>>,
    notes: serde_json::Value,
    quota: i64,
    now: DateTime<Utc>,
}

/// Insert the row of a SQL connection, under the quota of its
/// transport.
async fn insert_session(conn: &mut DbConnection, new: NewSession) -> Result<(), &'static str> {
    let NewSession {
        session_uuid,
        transport_row_id,
        mandate_id,
        user_id,
        asset_id,
        protocol: protocol_for_row,
        role: role_for_row,
        peer_ip,
        max_session_duration,
        session_deadline,
        notes,
        quota,
        now,
    } = new;
    let inserted: Result<bool, diesel::result::Error> = conn
        .transaction(|c| {
            async move {
                // Count and insert under the lock of the transport
                // row: two channels opened at once cannot both take
                // the last place, and a transport closed meanwhile
                // takes none.
                let still_open: Option<Option<DateTime<Utc>>> = db_transports::table
                    .filter(db_transports::id.eq(transport_row_id))
                    .select(db_transports::closed_at)
                    .for_update()
                    .first(c)
                    .await
                    .optional()?;
                if still_open != Some(None) {
                    return Ok(false);
                }
                let open: i64 = proxy_sessions::table
                    .filter(proxy_sessions::db_transport_id.eq(transport_row_id))
                    .filter(proxy_sessions::status.eq_any(["connecting", "active"]))
                    .count()
                    .get_result(c)
                    .await?;
                if open >= quota {
                    return Ok(false);
                }
                diesel::insert_into(proxy_sessions::table)
                    .values((
                        proxy_sessions::uuid.eq(session_uuid),
                        proxy_sessions::user_id.eq(user_id),
                        proxy_sessions::asset_id.eq(asset_id),
                        proxy_sessions::credential_id.eq("local"),
                        proxy_sessions::credential_username.eq(role_for_row),
                        proxy_sessions::session_type.eq(protocol_for_row),
                        proxy_sessions::status.eq("connecting"),
                        proxy_sessions::client_ip.eq(peer_ip),
                        proxy_sessions::is_recorded.eq(true),
                        proxy_sessions::bytes_sent.eq(0i64),
                        proxy_sessions::bytes_received.eq(0i64),
                        proxy_sessions::commands_count.eq(0i32),
                        proxy_sessions::metadata.eq(notes),
                        proxy_sessions::max_session_duration.eq(max_session_duration),
                        proxy_sessions::expires_at.eq(session_deadline),
                        proxy_sessions::db_mandate_id.eq(Some(mandate_id)),
                        proxy_sessions::db_transport_id.eq(Some(transport_row_id)),
                    ))
                    .execute(c)
                    .await?;
                diesel::update(db_mandates::table.filter(db_mandates::id.eq(mandate_id)))
                    .set(db_mandates::last_used_at.eq(Some(now)))
                    .execute(c)
                    .await?;
                Ok(true)
            }
            .scope_boxed()
        })
        .await;
    if !inserted.map_err(|_| "session row insert failed")? {
        return Err("transport closed meanwhile, or channel quota reached");
    }
    Ok(())
}

/// `AuthorizeDbChannel` with the service's pool: the answer, with
/// every refusal turned into the one that carries no reason.
pub async fn handle_authorize_channel(
    pool: &crate::db::DbPool,
    key: &TokenIssuerKey,
    transport_id: &str,
) -> AccessResponse {
    let mut conn = match pool.get().await {
        Ok(conn) => conn,
        Err(e) => {
            warn!(error = %e, "AuthorizeDbChannel: DB connection error, refuse");
            return AccessResponse::DbChannelRefused;
        }
    };
    match authorize_channel(
        &mut conn,
        key,
        transport_id,
        Utc::now(),
        max_channels_per_transport(),
    )
    .await
    {
        Ok(resolution) => AccessResponse::DbChannelAuthorized(Box::new(resolution)),
        Err(cause) => {
            info!(cause, "AuthorizeDbChannel refused");
            AccessResponse::DbChannelRefused
        }
    }
}

/// `AuthorizeDbChannel`: authorize one SQL connection on an
/// authenticated transport.
///
/// The request names the transport and nothing else: no destination,
/// no role, no database. What the client asked its tunnel for is not
/// an input. Everything the answer carries is read here, now:
///
/// - the transport is open and inside its deadline;
/// - its mandate was not revoked. A mandate a newer one replaced
///   still carries its transports: its secret is dead, they are not.
///   The opening window is not looked at: it bounds new transports,
///   not the channels of one that is open;
/// - the owner is active;
/// - the asset is the SQL asset the transport was opened for, of the
///   same engine and at the same route revision;
/// - the rule of that engine still grants it, with its approval;
/// - the transport carries fewer connections than its quota, counted
///   and written under the lock of the transport row.
///
/// On success the session row is inserted and a session token is
/// signed for the endpoint the supervisor must connect to: the SQL
/// server on a direct route, the SSH gateway otherwise. The token
/// names that gateway and the route revision.
///
/// Every refusal becomes the same fieldless answer at the call site;
/// the cause returned here is a log label.
pub(crate) async fn authorize_channel(
    conn: &mut DbConnection,
    key: &TokenIssuerKey,
    transport_id: &str,
    now: DateTime<Utc>,
    max_channels: i64,
) -> Result<DbChannelResolution, &'static str> {
    authorize(conn, key, transport_id, now, max_channels, None).await
}

/// `AuthorizeDbCancel` with the service's pool: the answer, with
/// every refusal turned into the one that carries no reason.
pub async fn handle_authorize_cancel(
    pool: &crate::db::DbPool,
    key: &TokenIssuerKey,
    transport_id: &str,
    session_id: &str,
) -> AccessResponse {
    let mut conn = match pool.get().await {
        Ok(conn) => conn,
        Err(e) => {
            warn!(error = %e, "AuthorizeDbCancel: DB connection error, refuse");
            return AccessResponse::DbChannelRefused;
        }
    };
    match authorize_cancel(&mut conn, key, transport_id, session_id, Utc::now()).await {
        Ok(resolution) => AccessResponse::DbChannelAuthorized(Box::new(resolution)),
        Err(cause) => {
            info!(cause, "AuthorizeDbCancel refused");
            AccessResponse::DbChannelRefused
        }
    }
}

/// `AuthorizeDbCancel`: authorize the socket of a cancel request.
///
/// A client stops a statement of one of its connections by a request
/// on a second socket. That socket is not a SQL connection: it serves
/// nothing, no row is inserted for it and it takes no place of the
/// quota. Everything else is checked as for a channel, now: the
/// transport the request came through is open, its mandate is not
/// revoked, its owner is active, the asset and its route are the
/// ones the transport was opened for, and the rule still grants the
/// engine.
///
/// `session_id` must then be a connection that lives: a row of that
/// engine, of the same user on the same asset, linked to a mandate,
/// connecting or active. Another user's connection, a connection to
/// another asset, one that ended and an identifier that is no row are
/// refused alike.
///
/// The token is signed for that session and for the same endpoint as
/// its own: the supervisor already knows which proxy serves it.
pub(crate) async fn authorize_cancel(
    conn: &mut DbConnection,
    key: &TokenIssuerKey,
    transport_id: &str,
    session_id: &str,
    now: DateTime<Utc>,
) -> Result<DbChannelResolution, &'static str> {
    let origin = Uuid::parse_str(session_id).map_err(|_| "session id unreadable")?;
    authorize(conn, key, transport_id, now, 0, Some(origin)).await
}

/// The checks and the answer shared by a channel and by the socket of
/// a cancel request. `origin` is `None` for a channel: a session row
/// is then inserted under the quota. With an `origin`, that live
/// session is the one the token names, and nothing is inserted.
async fn authorize(
    conn: &mut DbConnection,
    key: &TokenIssuerKey,
    transport_id: &str,
    now: DateTime<Utc>,
    max_channels: i64,
    origin: Option<Uuid>,
) -> Result<DbChannelResolution, &'static str> {
    let transport_uuid = Uuid::parse_str(transport_id).map_err(|_| "transport id unreadable")?;

    type TransportRow = (
        i32,
        Option<i32>,
        i32,
        i32,
        String,
        i32,
        IpNetwork,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    );
    let row: Option<TransportRow> = db_transports::table
        .filter(db_transports::uuid.eq(transport_uuid))
        .select((
            db_transports::id,
            db_transports::mandate_id,
            db_transports::user_id,
            db_transports::asset_id,
            db_transports::protocol,
            db_transports::route_revision,
            db_transports::peer_ip,
            db_transports::deadline_at,
            db_transports::closed_at,
        ))
        .first::<TransportRow>(conn)
        .await
        .optional()
        .map_err(|_| "db error loading the transport")?;
    let (
        transport_row_id,
        mandate_id,
        user_id,
        asset_id,
        protocol,
        transport_revision,
        peer_ip,
        transport_deadline,
        closed_at,
    ) = row.ok_or("unknown transport")?;
    if closed_at.is_some() {
        return Err("transport closed");
    }
    if transport_deadline.is_some_and(|d| d <= now) {
        return Err("transport deadline past");
    }
    let mandate_id = mandate_id.ok_or("mandate of the transport is gone")?;
    let (mandate_uuid, revoked_at, revoke_reason): (Uuid, Option<DateTime<Utc>>, Option<String>) =
        db_mandates::table
            .filter(db_mandates::id.eq(mandate_id))
            .select((
                db_mandates::uuid,
                db_mandates::revoked_at,
                db_mandates::revoke_reason,
            ))
            .first(conn)
            .await
            .map_err(|_| "mandate of the transport not found")?;
    if revoked_at.is_some() && revoke_reason.as_deref() != Some(REVOKE_REASON_SUPERSEDED) {
        return Err("mandate revoked");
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
    let target = load_target(conn, None, Some(asset_id))
        .await
        .map_err(|r| match r {
            TargetRefusal::Unknown => "asset unavailable",
            TargetRefusal::NotSql => "asset is not a SQL asset",
            TargetRefusal::RouteInvalid => "route of the asset cannot be used",
        })?;
    if target.engine.protocol() != protocol {
        return Err("engine of the asset changed since the transport opened");
    }
    if target.route_revision != transport_revision {
        return Err("route of the asset changed since the transport opened");
    }

    let user_uuid_text = user_uuid.to_string();
    let asset_uuid_text = target.uuid.to_string();
    let grant = mandate_grant::evaluate(
        conn,
        user_id,
        &user_uuid_text,
        target.id,
        &asset_uuid_text,
        &protocol,
        now,
    )
    .await
    .map_err(|why| match why {
        NotGranted::NeedsApproval => "approval no longer valid",
        NotGranted::NoRule => "access rule no longer grants this engine",
        NotGranted::Unread => "access could not be read",
    })?;
    // A connection never outlives its transport, whose deadline was
    // fixed when it opened.
    let session_deadline = earlier(
        connection_deadline(now, grant.max_session_duration, grant.approval_expires_at),
        transport_deadline,
    );
    if session_deadline.is_some_and(|d| d <= now) {
        return Err("connection deadline already past");
    }

    let RouteParts {
        hostname,
        sql_port,
        sql_role,
        config,
        route_mode,
        tls_server_name,
        tls_ca_pem,
        tls_cert_pin,
        broker_host,
        broker_port,
        gateway,
    } = route_parts(conn, &target).await?;

    let session_uuid = match origin {
        Some(origin) => {
            // The connection the cancel is about: live, of this user,
            // on this asset, of this engine. Nothing is written.
            let live: i64 = proxy_sessions::table
                .filter(proxy_sessions::uuid.eq(origin))
                .filter(proxy_sessions::user_id.eq(user_id))
                .filter(proxy_sessions::asset_id.eq(asset_id))
                .filter(proxy_sessions::session_type.eq(&protocol))
                .filter(proxy_sessions::db_mandate_id.is_not_null())
                .filter(proxy_sessions::status.eq_any(["connecting", "active"]))
                .count()
                .get_result(conn)
                .await
                .map_err(|_| "db error loading the session to cancel")?;
            if live != 1 {
                return Err("no live connection of this user on this asset to cancel");
            }
            origin
        }
        None => {
            let session_uuid = Uuid::new_v4();
            insert_session(
                conn,
                NewSession {
                    session_uuid,
                    transport_row_id,
                    mandate_id,
                    user_id,
                    asset_id,
                    protocol: protocol.clone(),
                    role: sql_role.clone(),
                    peer_ip,
                    max_session_duration: grant.max_session_duration,
                    session_deadline,
                    notes: grant.notes,
                    quota: max_channels.clamp(1, MAX_CHANNELS_CEILING),
                    now,
                },
            )
            .await?;
            session_uuid
        }
    };

    let resolution = seal(
        key,
        RouteParts {
            hostname,
            sql_port,
            sql_role,
            config,
            route_mode,
            tls_server_name,
            tls_ca_pem,
            tls_cert_pin,
            broker_host,
            broker_port,
            gateway,
        },
        target.route_revision,
        Ids {
            mandate_uuid: mandate_uuid.to_string(),
            transport_id: transport_uuid.to_string(),
            session_uuid,
            user_uuid: user_uuid_text,
            asset_uuid: asset_uuid_text,
            protocol,
        },
        session_deadline,
    )?;
    info!(
        mandate_uuid = %resolution.mandate_uuid,
        transport_id = %resolution.transport_id,
        session_id = %resolution.session_id,
        user_uuid = %resolution.user_uuid,
        asset_uuid = %resolution.asset_uuid,
        "SQL channel authorized"
    );
    Ok(resolution)
}

/// How long a test of a route may take before it is cut, in seconds.
/// The token it carries lives less; this bounds the sign-in.
pub const PROBE_SECONDS: i64 = 30;

/// `IssueDbProbe` with the service's pool: the answer, with every
/// refusal turned into the one that carries no reason.
pub async fn handle_issue_probe(
    pool: &crate::db::DbPool,
    enforcer: Option<&casbin::Enforcer>,
    key: &TokenIssuerKey,
    user_uuid: &str,
    asset_uuid: &str,
) -> AccessResponse {
    let mut conn = match pool.get().await {
        Ok(conn) => conn,
        Err(e) => {
            warn!(error = %e, "IssueDbProbe: DB connection error, refuse");
            return AccessResponse::DbChannelRefused;
        }
    };
    if !crate::handlers::caller_manages_assets(&mut conn, enforcer, user_uuid).await {
        info!(
            user_uuid,
            "IssueDbProbe refused: caller lacks assets:manage"
        );
        return AccessResponse::DbChannelRefused;
    }
    match authorize_probe(&mut conn, key, user_uuid, asset_uuid, Utc::now()).await {
        Ok(resolution) => AccessResponse::DbChannelAuthorized(Box::new(resolution)),
        Err(cause) => {
            info!(cause, "IssueDbProbe refused");
            AccessResponse::DbChannelRefused
        }
    }
}

/// `IssueDbProbe`: authorize one test of the route of a SQL asset.
///
/// The permission of the caller was decided before this is called.
/// Here: the caller is an account that lives, and the asset is a SQL
/// asset whose stored route can be used. No mandate, no transport and
/// no access rule is looked at: an administrator tests an asset
/// before anyone is granted it.
///
/// Nothing is written. The session the token names is an identifier
/// made for the test, of no row. The answer carries no mandate and no
/// transport, and a deadline a few seconds away.
pub(crate) async fn authorize_probe(
    conn: &mut DbConnection,
    key: &TokenIssuerKey,
    user_uuid: &str,
    asset_uuid: &str,
    now: DateTime<Utc>,
) -> Result<DbChannelResolution, &'static str> {
    let user = Uuid::parse_str(user_uuid).map_err(|_| "user id unreadable")?;
    let asset = Uuid::parse_str(asset_uuid).map_err(|_| "asset id unreadable")?;
    let (active, deleted): (bool, bool) = users::table
        .filter(users::uuid.eq(user))
        .select((users::is_active, users::is_deleted))
        .first(conn)
        .await
        .map_err(|_| "caller not found")?;
    if !active || deleted {
        return Err("caller inactive");
    }
    let target = load_target(conn, Some(asset), None)
        .await
        .map_err(|r| match r {
            TargetRefusal::Unknown => "asset unavailable",
            TargetRefusal::NotSql => "asset is not a SQL asset",
            TargetRefusal::RouteInvalid => "route of the asset cannot be used",
        })?;
    let parts = route_parts(conn, &target).await?;
    let resolution = seal(
        key,
        parts,
        target.route_revision,
        Ids {
            mandate_uuid: String::new(),
            transport_id: String::new(),
            session_uuid: Uuid::new_v4(),
            user_uuid: user.to_string(),
            asset_uuid: target.uuid.to_string(),
            protocol: target.engine.protocol().to_string(),
        },
        Some(now + chrono::Duration::seconds(PROBE_SECONDS)),
    )?;
    info!(
        session_id = %resolution.session_id,
        user_uuid = %resolution.user_uuid,
        asset_uuid = %resolution.asset_uuid,
        "SQL route test authorized"
    );
    Ok(resolution)
}
/// What a connection to a SQL asset needs, read from its rows.
struct RouteParts {
    hostname: String,
    sql_port: u16,
    sql_role: String,
    config: serde_json::Value,
    route_mode: DbRouteMode,
    tls_server_name: Option<String>,
    tls_ca_pem: Option<String>,
    tls_cert_pin: Option<String>,
    broker_host: String,
    broker_port: u16,
    gateway: Option<DbGatewayAccess>,
}

/// Whom an authorization is for.
struct Ids {
    mandate_uuid: String,
    transport_id: String,
    session_uuid: Uuid,
    user_uuid: String,
    asset_uuid: String,
    protocol: String,
}

/// Read the destination, the role, the trust anchors and the gateway
/// of a target, as they are now.
async fn route_parts(conn: &mut DbConnection, target: &Target) -> Result<RouteParts, &'static str> {
    let (hostname, port, sql_role, config): (String, i32, String, serde_json::Value) =
        assets::table
            .filter(assets::id.eq(target.id))
            .select((
                assets::hostname,
                assets::port,
                assets::connection_username,
                assets::connection_config,
            ))
            .first(conn)
            .await
            .map_err(|_| "asset row unreadable")?;
    let sql_port = u16::try_from(port).map_err(|_| "port of the asset out of range")?;
    if sql_role.trim().is_empty() {
        return Err("the asset names no SQL role");
    }
    let route_mode = target.route.mode();
    let uses_tls = route_mode.uses_sql_tls();
    let tls_server_name = target.route.tls_server_name().map(str::to_string);
    let (tls_ca_pem, tls_cert_pin) = if uses_tls {
        (
            config_text(&config, shared::db_mandate::CONFIG_TLS_CA_PEM),
            config_text(&config, shared::db_mandate::CONFIG_TLS_CERT_PIN),
        )
    } else {
        (None, None)
    };

    let gateway = match target.route.gateway_asset_id() {
        None => None,
        Some(gateway_id) => {
            type GatewayRow = (Uuid, String, i32, String, String, bool, serde_json::Value);
            let (uuid, host, port, username, asset_type, deleted, gw_config): GatewayRow =
                assets::table
                    .filter(assets::id.eq(gateway_id))
                    .select((
                        assets::uuid,
                        assets::hostname,
                        assets::port,
                        assets::connection_username,
                        assets::asset_type,
                        assets::is_deleted,
                        assets::connection_config,
                    ))
                    .first(conn)
                    .await
                    .map_err(|_| "gateway row unreadable")?;
            // Read a second time: `load_target` checked it a moment
            // ago, and this is the row the answer is built from.
            if !gateway_is_usable(&asset_type, deleted, &gw_config) {
                return Err("gateway cannot be used");
            }
            let expected_host_key =
                config_text(&gw_config, "ssh_host_key").ok_or("gateway has no approved key")?;
            let gateway_port =
                u16::try_from(port).map_err(|_| "port of the gateway out of range")?;
            Some((
                host,
                gateway_port,
                DbGatewayAccess {
                    asset_uuid: uuid.to_string(),
                    username,
                    auth_type: config_text(&gw_config, "auth_type")
                        .unwrap_or_else(|| "password".into()),
                    // The copies sealed for the SQL proxy: the vault
                    // refuses it the ones of the SSH proxy (ADR 016).
                    password_ciphertext: config_text(&gw_config, "gateway_password"),
                    private_key_ciphertext: config_text(&gw_config, "gateway_private_key"),
                    passphrase_ciphertext: config_text(&gw_config, "gateway_passphrase"),
                    expected_host_key,
                },
            ))
        }
    };
    // The endpoint the supervisor connects to: the SQL server itself
    // on a direct route, the gateway otherwise.
    let (broker_host, broker_port, gateway) = match gateway {
        None => (hostname.clone(), sql_port, None),
        Some((host, port, access)) => (host, port, Some(access)),
    };
    if route_mode.uses_gateway() != gateway.is_some() {
        return Err("route and gateway disagree");
    }
    Ok(RouteParts {
        hostname,
        sql_port,
        sql_role,
        config,
        route_mode,
        tls_server_name,
        tls_ca_pem,
        tls_cert_pin,
        broker_host,
        broker_port,
        gateway,
    })
}

/// Sign the token for the endpoint the supervisor must connect to and
/// build the answer. An answer whose fields disagree with its route is
/// not built.
fn seal(
    key: &TokenIssuerKey,
    parts: RouteParts,
    revision: i32,
    ids: Ids,
    session_deadline: Option<DateTime<Utc>>,
) -> Result<DbChannelResolution, &'static str> {
    let RouteParts {
        hostname,
        sql_port,
        sql_role,
        config,
        route_mode,
        tls_server_name,
        tls_ca_pem,
        tls_cert_pin,
        broker_host,
        broker_port,
        gateway,
    } = parts;
    let route_revision = u32::try_from(revision).map_err(|_| "route revision out of range")?;
    let token_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let session_token = SessionToken::mint_routed(
        key,
        token_now,
        SessionTokenParams {
            session_id: ids.session_uuid.to_string(),
            user_uuid: ids.user_uuid.clone(),
            asset_uuid: ids.asset_uuid.clone(),
            protocol: ids.protocol.clone(),
            host: broker_host.clone(),
            port: broker_port,
            target_service: Service::ProxyDb,
        },
        None,
        TokenRoute {
            gateway_asset_uuid: gateway
                .as_ref()
                .map(|g| g.asset_uuid.clone())
                .unwrap_or_default(),
            route_revision,
        },
    )
    .and_then(|token| token.to_bytes())
    .map_err(|_| "token signing failed")?;

    let resolution = DbChannelResolution {
        mandate_uuid: ids.mandate_uuid,
        transport_id: ids.transport_id,
        session_id: ids.session_uuid.to_string(),
        user_uuid: ids.user_uuid,
        asset_uuid: ids.asset_uuid,
        protocol: ids.protocol,
        route_mode,
        route_revision,
        broker_host,
        broker_port,
        sql_host: hostname,
        sql_port,
        tls_server_name,
        tls_ca_pem,
        tls_cert_pin,
        sql_role,
        sql_database: config_text(&config, shared::db_mandate::CONFIG_DATABASE),
        sql_password_ciphertext: config_text(&config, "password"),
        gateway,
        session_token,
        session_deadline: session_deadline.map(|d| d.timestamp()),
    };
    // Nothing is completed from a default downstream: an answer whose
    // route-dependent fields disagree with its route is not sent.
    if !resolution.is_consistent() {
        return Err("resolution inconsistent with its route");
    }
    debug_assert!(matches!(
        resolution.route_mode,
        DbRouteMode::DirectTls | DbRouteMode::SshTls | DbRouteMode::SshLoopback
    ));
    Ok(resolution)
}

// ---------------------------------------------------------------------
// Revocation and address list
// ---------------------------------------------------------------------

/// `RevokeDbMandate`: mark a mandate revoked.
///
/// Whether the actor may revoke (owner, or `sessions:supervise`) is
/// decided by vauban-web, which holds the session. Here the reason must
/// be one a caller may give, and a person who revokes must be an active
/// account.
///
/// A mandate already replaced by a newer one (`superseded`) can still
/// be revoked: its secret opens nothing, but the transports it opened
/// are alive, and an explicit revocation is what closes them. The
/// reason is then rewritten, so that the proxy and the lists see a
/// revocation and no longer a replacement.
pub async fn handle_revoke(
    conn: &mut DbConnection,
    mandate_uuid: &str,
    revoked_by_uuid: &str,
    reason: &str,
    now: DateTime<Utc>,
) -> AccessResponse {
    let not_revoked = AccessResponse::DbMandateRevoked { revoked: false };
    let (Ok(mandate_uuid), Ok(actor_uuid)) = (
        Uuid::parse_str(mandate_uuid),
        Uuid::parse_str(revoked_by_uuid),
    ) else {
        return not_revoked;
    };
    let active_actor = mandate_grant::active_user_id(conn, actor_uuid).await;
    let Some(actor) = revoke_actor(reason, active_actor) else {
        warn!(reason, "RevokeDbMandate: reason or actor refused");
        return not_revoked;
    };
    let updated = diesel::update(
        db_mandates::table
            .filter(db_mandates::uuid.eq(mandate_uuid))
            .filter(
                db_mandates::revoked_at
                    .is_null()
                    .or(db_mandates::revoke_reason.eq(REVOKE_REASON_SUPERSEDED)),
            ),
    )
    .set((
        db_mandates::revoked_at.eq(Some(now)),
        db_mandates::revoked_by_id.eq(actor.user_id()),
        db_mandates::revoke_reason.eq(Some(reason)),
    ))
    .execute(conn)
    .await;
    match updated {
        Ok(1) => {
            info!(mandate_uuid = %mandate_uuid, reason, "SQL mandate revoked");
            AccessResponse::DbMandateRevoked { revoked: true }
        }
        Ok(_) => not_revoked,
        Err(e) => {
            warn!(error = %e, "RevokeDbMandate: update failed");
            not_revoked
        }
    }
}

/// `ListDbMandateAddresses`: the addresses the listener answers to.
///
/// Read by the proxy when it starts. No hash leaves this function: the
/// proxy holds addresses at rest, never something a secret could be
/// checked against.
pub async fn handle_list_addresses(conn: &mut DbConnection, now: DateTime<Utc>) -> AccessResponse {
    let rows: Vec<(Uuid, IpNetwork, DateTime<Utc>)> = match db_mandates::table
        .filter(db_mandates::revoked_at.is_null())
        .filter(db_mandates::window_ends_at.gt(now))
        .order(db_mandates::window_ends_at.asc())
        .limit(MAX_LISTED_ADDRESSES)
        .select((
            db_mandates::uuid,
            db_mandates::allowed_ip,
            db_mandates::window_ends_at,
        ))
        .load(conn)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "ListDbMandateAddresses: query failed");
            Vec::new()
        }
    };
    AccessResponse::DbMandateAddresses {
        entries: rows
            .into_iter()
            .map(|(uuid, ip, window_ends_at)| DbMandateAddress {
                mandate_uuid: uuid.to_string(),
                ip: shared::db_mandate::canonical_ip(ip.ip()).to_string(),
                window_ends_at: window_ends_at.timestamp(),
            })
            .collect(),
    }
}

/// `CloseDbTransport`: record that a transport ended.
///
/// The proxy sees the SSH connection end; this service writes the row.
/// The closure is written once: a transport already closed keeps its
/// date and its cause, and the answer says nothing was closed. From
/// then on no connection is authorized on it.
pub async fn handle_close_transport(
    conn: &mut DbConnection,
    transport_id: &str,
    cause: DbCloseCause,
    now: DateTime<Utc>,
) -> AccessResponse {
    let not_closed = AccessResponse::DbTransportClosed { closed: false };
    let Ok(transport_uuid) = Uuid::parse_str(transport_id) else {
        return not_closed;
    };
    // `GREATEST`: the closure constraint wants `closed_at >= opened_at`,
    // and a transport opened and closed within one clock step, or a
    // proxy whose clock is behind, must still be closable.
    let result = diesel::update(
        db_transports::table
            .filter(db_transports::uuid.eq(transport_uuid))
            .filter(db_transports::closed_at.is_null()),
    )
    .set((
        db_transports::closed_at.eq(diesel::dsl::sql::<
            diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>,
        >("GREATEST(opened_at, ")
        .bind::<diesel::sql_types::Timestamptz, _>(now)
        .sql(")")),
        db_transports::close_cause.eq(Some(cause.as_str())),
    ))
    .execute(conn)
    .await;
    match result {
        Ok(1) => {
            info!(transport_id = %transport_uuid, cause = cause.as_str(), "SQL transport closed");
            AccessResponse::DbTransportClosed { closed: true }
        }
        Ok(_) => not_closed,
        Err(e) => {
            warn!(error = %e, "CloseDbTransport: update failed");
            not_closed
        }
    }
}

/// What is written on the row of a SQL connection whose proxy is
/// gone. A constant: nothing of the connection is in it.
pub const ORPHAN_SESSION_REASON: &str = "The SQL proxy that held the connection stopped.";

/// `CloseOrphanDbTransports`: the SQL proxy has just started.
///
/// It holds nothing yet, and it is the only process that ever holds a
/// transport: every row still open belonged to an instance that is
/// gone. They are closed with the cause `proxy_gone`, so that no
/// transport nobody serves keeps a place in the quota of its mandate
/// or shows as an open tunnel. A row already closed keeps its date
/// and its cause.
///
/// The SQL connections those transports carried are gone with them,
/// and nobody is left to report their end: their rows are closed
/// here, in the same transaction. One that was served is terminated;
/// one that was still being established is failed. No other row is
/// touched: only an open row linked to a transport is a SQL
/// connection.
pub async fn handle_close_orphan_transports(
    conn: &mut DbConnection,
    now: DateTime<Utc>,
) -> AccessResponse {
    let result = conn
        .transaction::<usize, diesel::result::Error, _>(|c| {
            async move {
                for (was, becomes) in [("active", "terminated"), ("connecting", "failed")] {
                    diesel::update(
                        proxy_sessions::table
                            .filter(proxy_sessions::db_transport_id.is_not_null())
                            .filter(proxy_sessions::status.eq(was)),
                    )
                    .set((
                        proxy_sessions::status.eq(becomes),
                        proxy_sessions::disconnected_at.eq(Some(now)),
                        proxy_sessions::termination_reason.eq(Some(ORPHAN_SESSION_REASON)),
                    ))
                    .execute(c)
                    .await?;
                }
                diesel::update(db_transports::table.filter(db_transports::closed_at.is_null()))
                    .set((
                        db_transports::closed_at.eq(diesel::dsl::sql::<
                            diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>,
                        >(
                            "GREATEST(opened_at, "
                        )
                        .bind::<diesel::sql_types::Timestamptz, _>(now)
                        .sql(")")),
                        db_transports::close_cause.eq(Some(DbCloseCause::ProxyGone.as_str())),
                    ))
                    .execute(c)
                    .await
            }
            .scope_boxed()
        })
        .await;
    match result {
        Ok(closed) => {
            if closed > 0 {
                info!(closed, "SQL transports of a previous proxy instance closed");
            }
            AccessResponse::DbOrphanTransportsClosed {
                closed: u32::try_from(closed).unwrap_or(u32::MAX),
            }
        }
        Err(e) => {
            warn!(error = %e, "CloseOrphanDbTransports: update failed");
            AccessResponse::Error("orphan transports not closed".to_string())
        }
    }
}

#[cfg(test)]
#[path = "db_mandate_tests.rs"]
mod tests;
