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
//! transport has a deadline of its own, fixed when it opens.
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
use shared::messages::{AccessResponse, DbMandateAddress, DbMandateDenial, DbTransportResolution};
use tracing::{info, warn};
use uuid::Uuid;

use crate::db::DbConnection;
use crate::mandate::{ResolutionCounter, connection_deadline, minutes_from, revoke_actor};
use crate::mandate_grant::{self, Grant};
use crate::schema::{assets, db_mandates, db_transports, users};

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
        Err(true) => return denied(DbMandateDenial::ApprovalRequired),
        Err(false) => return denied(DbMandateDenial::NotAllowed),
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
    .map_err(|missing_approval| {
        if missing_approval {
            "approval no longer valid"
        } else {
            "access rule no longer grants this engine"
        }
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

#[cfg(test)]
#[path = "db_mandate_tests.rs"]
mod tests;
