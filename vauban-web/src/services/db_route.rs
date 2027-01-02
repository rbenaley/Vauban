//! Route of a SQL asset, as the web form and the API submit it.
//!
//! One service for both entry points, so that what the form refuses
//! the API refuses too. The shape of a route is decided by
//! [`shared::db_mandate::Route`], which vauban-access uses as well;
//! this module adds what only the web tier can check when an asset is
//! written: that the gateway named is an SSH asset in a state to be
//! one, and that the trust anchors pasted by the administrator are
//! what they claim to be.
//!
//! Nothing here is trusted later: vauban-access reads the asset and
//! its gateway again when it issues a mandate and at each channel.

use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use serde::Deserialize;
use shared::db_mandate::{
    AnchorError, CONFIG_DATABASE, CONFIG_TLS_CA_PEM, CONFIG_TLS_CERT_PIN, DbRouteMode, Route,
    RouteError, RouteFingerprint, is_bastion_local_literal, route_revision_must_change,
    validate_ca_pem, validate_cert_pin,
};
use uuid::Uuid;

use crate::models::asset::{Asset, AssetType, TrustAnchorFlag};
use crate::schema::assets;

/// Longest SQL role or database name accepted, in bytes. PostgreSQL
/// keeps 63 and MySQL 32 for a user, 64 for a schema; the engine has
/// the last word.
pub const MAX_SQL_IDENTIFIER_BYTES: usize = 64;

/// The route fields of a create or update request. Every field is
/// optional on the wire: which ones a route needs is decided by its
/// mode, and a field sent for an asset that is not a SQL asset is
/// refused, not ignored.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DbRouteFields {
    /// `direct_tls`, `ssh_tls` or `ssh_loopback`.
    #[serde(default)]
    pub db_route_mode: Option<String>,
    /// UUID of the SSH asset used as a gateway.
    #[serde(default)]
    pub db_gateway_asset_uuid: Option<String>,
    /// Name the certificate of the engine must carry.
    #[serde(default)]
    pub db_tls_server_name: Option<String>,
    /// Private CA of the asset, PEM. When set, the only trust root.
    #[serde(default)]
    pub db_tls_ca_pem: Option<String>,
    /// SHA-256 of the engine's leaf certificate, lowercase hex.
    #[serde(default)]
    pub db_tls_cert_pin: Option<String>,
    /// Initial database.
    #[serde(default)]
    pub db_database: Option<String>,
    /// SQL role the proxy signs in with.
    #[serde(default)]
    pub db_role: Option<String>,
}

impl DbRouteFields {
    /// True when no field was sent at all.
    pub fn is_empty(&self) -> bool {
        self.db_route_mode.is_none()
            && self.db_gateway_asset_uuid.is_none()
            && self.db_tls_server_name.is_none()
            && self.db_tls_ca_pem.is_none()
            && self.db_tls_cert_pin.is_none()
            && self.db_database.is_none()
            && self.db_role.is_none()
    }
}

/// Why a submitted route is refused. The text is shown to the
/// administrator; it names no secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DbRouteRefusal {
    #[error("SQL assets cannot be created or changed while ssh.database.enabled = false")]
    ListenerOff,
    #[error("route fields are only valid on a MySQL or PostgreSQL asset")]
    NotASqlAsset,
    #[error("a route mode is required: direct_tls, ssh_tls or ssh_loopback")]
    ModeRequired,
    #[error("{0}")]
    Route(#[from] RouteError),
    #[error("{0}")]
    Anchor(#[from] AnchorError),
    #[error("the SSH gateway must be given by the UUID of an asset")]
    GatewayUuidInvalid,
    #[error("the SSH gateway asset does not exist")]
    GatewayUnknown,
    #[error("{}", crate::error::NOT_READ)]
    GatewayUnread,
    #[error("the gateway must be an SSH asset")]
    GatewayNotSsh,
    #[error(
        "the SSH gateway has no approved host key: fetch and approve it on the gateway asset first"
    )]
    GatewayWithoutHostKey,
    #[error(
        "the host key of the SSH gateway no longer matches the approved one: resolve it on the \
         gateway asset first"
    )]
    GatewayHostKeyMismatch,
    #[error(
        "a direct route cannot target the bastion itself (loopback, unspecified or link-local \
         address)"
    )]
    BastionLocalTarget,
    #[error("a SQL role is required: the account the proxy signs in with")]
    RoleRequired,
    #[error(
        "the SQL role must be 1 to {MAX_SQL_IDENTIFIER_BYTES} bytes without control characters"
    )]
    RoleInvalid,
    #[error(
        "the initial database must be at most {MAX_SQL_IDENTIFIER_BYTES} bytes without control \
         characters"
    )]
    DatabaseInvalid,
}

/// A route that passed every check, ready to be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDbRoute {
    pub route: Route,
    pub sql_role: String,
    pub tls_ca_pem: Option<String>,
    pub tls_cert_pin: Option<String>,
    pub database: Option<String>,
}

/// A blank field is an absent field: an HTML form sends every input,
/// filled or not. What is left is used exactly as written.
fn nonblank(value: Option<&str>) -> Option<&str> {
    value.filter(|v| !v.trim().is_empty())
}

fn checked_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SQL_IDENTIFIER_BYTES
        && !value.chars().any(char::is_control)
}

/// Refuse route fields sent for an asset that is not a SQL asset.
pub fn refuse_on_non_sql(fields: &DbRouteFields) -> Result<(), DbRouteRefusal> {
    if fields.is_empty() {
        Ok(())
    } else {
        Err(DbRouteRefusal::NotASqlAsset)
    }
}

/// What makes an asset usable as a gateway, read from its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayState {
    pub id: i32,
    pub asset_type: AssetType,
    pub is_deleted: bool,
    pub has_pinned_host_key: bool,
    pub host_key_mismatch: bool,
}

impl GatewayState {
    /// Read the state from an asset row.
    pub fn of(asset: &Asset) -> Self {
        let flag = TrustAnchorFlag::SshHostKeyMismatch;
        Self {
            id: asset.id,
            asset_type: asset.asset_type,
            is_deleted: asset.is_deleted,
            has_pinned_host_key: flag
                .pin_in(&asset.connection_config)
                .is_some_and(|k| !k.trim().is_empty()),
            host_key_mismatch: asset
                .connection_config
                .get(flag.key())
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
        }
    }

    /// An SSH asset, not deleted, with an approved host key that still
    /// matches. A deleted asset answers like an unknown one.
    pub fn usable(&self) -> Result<i32, DbRouteRefusal> {
        if self.is_deleted {
            return Err(DbRouteRefusal::GatewayUnknown);
        }
        if self.asset_type != AssetType::Ssh {
            return Err(DbRouteRefusal::GatewayNotSsh);
        }
        if !self.has_pinned_host_key {
            return Err(DbRouteRefusal::GatewayWithoutHostKey);
        }
        if self.host_key_mismatch {
            return Err(DbRouteRefusal::GatewayHostKeyMismatch);
        }
        Ok(self.id)
    }
}

/// Look the gateway up by its UUID and check that it can be one.
pub async fn load_gateway(
    conn: &mut diesel_async::AsyncPgConnection,
    gateway_uuid: &str,
) -> Result<i32, DbRouteRefusal> {
    let uuid =
        Uuid::parse_str(gateway_uuid.trim()).map_err(|_| DbRouteRefusal::GatewayUuidInvalid)?;
    let asset: Asset = assets::table
        .filter(assets::uuid.eq(uuid))
        .select(Asset::as_select())
        .first(conn)
        .await
        .optional()
        .map_err(|e| {
            tracing::error!(error = %e, "SSH gateway not read");
            DbRouteRefusal::GatewayUnread
        })?
        .ok_or(DbRouteRefusal::GatewayUnknown)?;
    GatewayState::of(&asset).usable()
}

/// The SSH assets that can be chosen as a gateway right now, as
/// `(uuid, name)`, in name order: not deleted, with an approved host
/// key that still matches. The form offers these and no other; a
/// request that names another one is refused by [`load_gateway`].
pub async fn gateway_options(
    conn: &mut diesel_async::AsyncPgConnection,
) -> Result<Vec<(String, String)>, diesel::result::Error> {
    let candidates: Vec<Asset> = assets::table
        .filter(assets::asset_type.eq(AssetType::Ssh))
        .filter(assets::is_deleted.eq(false))
        .order(assets::name.asc())
        .select(Asset::as_select())
        .load(conn)
        .await?;
    Ok(candidates
        .iter()
        .filter(|a| GatewayState::of(a).usable().is_ok())
        .map(|a| (a.uuid.to_string(), a.name.clone()))
        .collect())
}

/// The route fields of an HTML form. A form sends every input, filled
/// or not, so blank values are absent ones. The SQL role is the
/// account field every asset form has.
pub fn fields_from_form(
    mode: Option<&str>,
    gateway_uuid: Option<&str>,
    tls_server_name: Option<&str>,
    tls_ca_pem: Option<&str>,
    tls_cert_pin: Option<&str>,
    database: Option<&str>,
    role: Option<&str>,
) -> DbRouteFields {
    let keep = |v: Option<&str>| nonblank(v).map(str::to_string);
    DbRouteFields {
        db_route_mode: keep(mode),
        db_gateway_asset_uuid: keep(gateway_uuid),
        db_tls_server_name: keep(tls_server_name).map(|n| n.trim().to_string()),
        db_tls_ca_pem: keep(tls_ca_pem),
        db_tls_cert_pin: keep(tls_cert_pin),
        db_database: keep(database),
        db_role: keep(role),
    }
}

/// Check a submitted route. Pure: the gateway has already been looked
/// up, and `gateway_asset_id` is `None` when the request named none.
///
/// `hostname` is the SQL destination exactly as it will be stored.
/// `allow_loopback_targets` mirrors `[ssh.database]`: only then may a
/// direct route target the bastion itself.
pub fn resolve(
    fields: &DbRouteFields,
    hostname: &str,
    gateway_asset_id: Option<i32>,
    allow_loopback_targets: bool,
) -> Result<ResolvedDbRoute, DbRouteRefusal> {
    let mode = nonblank(fields.db_route_mode.as_deref()).ok_or(DbRouteRefusal::ModeRequired)?;
    let mode = DbRouteMode::parse(mode).ok_or(RouteError::UnknownMode)?;
    let tls_name = nonblank(fields.db_tls_server_name.as_deref());
    let route = Route::build(mode, hostname, gateway_asset_id, tls_name)?;

    if mode == DbRouteMode::DirectTls
        && !allow_loopback_targets
        && is_bastion_local_literal(hostname)
    {
        return Err(DbRouteRefusal::BastionLocalTarget);
    }

    let ca = nonblank(fields.db_tls_ca_pem.as_deref());
    let pin = nonblank(fields.db_tls_cert_pin.as_deref()).map(str::trim);
    if !mode.uses_sql_tls() {
        if ca.is_some() || pin.is_some() {
            return Err(RouteError::TlsNotAllowed.into());
        }
    } else {
        if let Some(ca) = ca {
            validate_ca_pem(ca)?;
        }
        if let Some(pin) = pin {
            validate_cert_pin(pin)?;
        }
    }

    let role = nonblank(fields.db_role.as_deref())
        .map(str::trim)
        .ok_or(DbRouteRefusal::RoleRequired)?;
    if !checked_identifier(role) {
        return Err(DbRouteRefusal::RoleInvalid);
    }
    let database = nonblank(fields.db_database.as_deref()).map(str::trim);
    if database.is_some_and(|d| !checked_identifier(d)) {
        return Err(DbRouteRefusal::DatabaseInvalid);
    }

    Ok(ResolvedDbRoute {
        route,
        sql_role: role.to_string(),
        tls_ca_pem: ca.map(|c| c.trim().to_string()),
        tls_cert_pin: pin.map(str::to_string),
        database: database.map(str::to_string),
    })
}

/// The fields an update means, once what it does not mention is taken
/// from the stored route. An absent field keeps the stored value; an
/// empty one clears it (and is then refused if the route needs it).
///
/// The gateway is handled apart, because it is named by UUID in a
/// request and held by id in a row: `Ok(None)` from this function's
/// second value means "keep the stored gateway".
pub fn effective_fields(stored: &ResolvedDbRoute, request: &DbRouteFields) -> DbRouteFields {
    let keep = |requested: &Option<String>, current: Option<&str>| -> Option<String> {
        match requested {
            Some(v) => Some(v.clone()),
            None => current.map(str::to_string),
        }
    };
    DbRouteFields {
        db_route_mode: keep(&request.db_route_mode, Some(stored.route.mode().as_str())),
        db_gateway_asset_uuid: request.db_gateway_asset_uuid.clone(),
        db_tls_server_name: keep(&request.db_tls_server_name, stored.route.tls_server_name()),
        db_tls_ca_pem: keep(&request.db_tls_ca_pem, stored.tls_ca_pem.as_deref()),
        db_tls_cert_pin: keep(&request.db_tls_cert_pin, stored.tls_cert_pin.as_deref()),
        db_database: keep(&request.db_database, stored.database.as_deref()),
        db_role: keep(&request.db_role, Some(&stored.sql_role)),
    }
}

/// The gateway an update means. A request that names one has it
/// looked up and checked. A request that names none keeps the stored
/// gateway when the route still uses one, and has none when the route
/// becomes direct: the administrator who switches to a direct route
/// does not have to blank the gateway field as well.
pub async fn effective_gateway(
    conn: &mut diesel_async::AsyncPgConnection,
    stored: &ResolvedDbRoute,
    fields: &DbRouteFields,
) -> Result<Option<i32>, DbRouteRefusal> {
    if let Some(named) = nonblank(fields.db_gateway_asset_uuid.as_deref()) {
        return load_gateway(conn, named).await.map(Some);
    }
    let direct = nonblank(fields.db_route_mode.as_deref())
        .and_then(DbRouteMode::parse)
        .is_some_and(|m| !m.uses_gateway());
    if direct || fields.db_gateway_asset_uuid.is_some() {
        // Direct route, or a gateway field sent blank on purpose.
        return Ok(None);
    }
    Ok(stored.route.gateway_asset_id())
}

/// The SQL assets that still name `gateway_id` as their gateway and
/// are not deleted, as `(uuid, name)`. A gateway with dependents
/// cannot be deleted, nor turned into something that is not an SSH
/// asset.
pub async fn dependents_of_gateway(
    conn: &mut diesel_async::AsyncPgConnection,
    gateway_id: i32,
) -> Result<Vec<(Uuid, String)>, diesel::result::Error> {
    assets::table
        .filter(assets::ssh_gateway_asset_id.eq(gateway_id))
        .filter(assets::is_deleted.eq(false))
        .order(assets::name.asc())
        .select((assets::uuid, assets::name))
        .load(conn)
        .await
}

/// Message shown when a gateway cannot be deleted. Names at most
/// five of the SQL assets that use it; names are shown as text by the
/// flash, which escapes them.
pub fn gateway_in_use_message(dependents: &[(Uuid, String)]) -> String {
    const SHOWN: usize = 5;
    let names: Vec<&str> = dependents
        .iter()
        .take(SHOWN)
        .map(|(_, n)| n.as_str())
        .collect();
    let more = dependents.len().saturating_sub(SHOWN);
    let tail = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    format!(
        "This asset is the SSH gateway of {} SQL asset(s): {}{}. Give them another route before \
         deleting it.",
        dependents.len(),
        names.join(", "),
        tail
    )
}

/// Move the route revision of every SQL asset that goes through
/// `gateway_id`. Called in the transaction that changes what a
/// connection through that gateway trusts or is routed by: its
/// address, its port, its pinned host key. Mandates and transports
/// bound to the earlier revision then open nothing. Returns the
/// number of assets moved.
pub async fn bump_dependents_of_gateway(
    conn: &mut diesel_async::AsyncPgConnection,
    gateway_id: i32,
) -> Result<usize, diesel::result::Error> {
    diesel::update(
        assets::table
            .filter(assets::ssh_gateway_asset_id.eq(gateway_id))
            .filter(assets::db_route_revision.is_not_null()),
    )
    .set(assets::db_route_revision.eq(assets::db_route_revision + 1))
    .execute(conn)
    .await
}

/// [`bump_dependents_of_gateway`] on a connection of its own.
pub async fn bump_dependents_of_gateway_in(
    state: &crate::AppState,
    gateway_id: i32,
) -> Result<usize, String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    bump_dependents_of_gateway(&mut conn, gateway_id)
        .await
        .map_err(|e| e.to_string())
}

/// The gateway of a SQL asset, as the pages and the API show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayView {
    pub uuid: Uuid,
    pub name: String,
    /// Hostname of the gateway asset, shown next to a SQL destination
    /// that is reached through it.
    pub hostname: String,
    /// Why the gateway cannot carry a connection now, as a sentence;
    /// `None` when it can.
    pub problem: Option<&'static str>,
}

/// Read the gateway of a SQL asset for display. `None` when the asset
/// names none, or names a row that is gone.
pub async fn gateway_view(
    conn: &mut diesel_async::AsyncPgConnection,
    gateway_id: Option<i32>,
) -> Option<GatewayView> {
    let asset: Asset = assets::table
        .filter(assets::id.eq(gateway_id?))
        .select(Asset::as_select())
        .first(conn)
        .await
        .ok()?;
    let problem = match GatewayState::of(&asset).usable() {
        Ok(_) => None,
        Err(DbRouteRefusal::GatewayUnknown) => Some("This gateway asset was deleted."),
        Err(DbRouteRefusal::GatewayNotSsh) => Some("This asset is not an SSH asset."),
        Err(DbRouteRefusal::GatewayWithoutHostKey) => {
            Some("No SSH host key is approved for this gateway.")
        }
        Err(DbRouteRefusal::GatewayHostKeyMismatch) => {
            Some("The SSH host key of this gateway no longer matches the approved one.")
        }
        Err(_) => Some("This gateway cannot be used."),
    };
    Some(GatewayView {
        uuid: asset.uuid,
        name: asset.name,
        hostname: asset.hostname,
        problem,
    })
}

/// Pin the host key of an SSH asset, and move the route revision of
/// the SQL assets behind it when the key changes, in one transaction.
///
/// The host key of a gateway is what a SQL connection through it
/// trusts. A mandate or a tunnel issued under the earlier key must not
/// go on under the new one: it was issued for another answer to "who
/// is at the other end". With the revision moved, they open nothing
/// and the user asks for a new mandate.
///
/// Returns what [`crate::models::asset::patch_connection_config`]
/// returns: `0` when the pin is no longer the one the decision was
/// made on, and then nothing moves.
pub async fn pin_host_key(
    conn: &mut diesel_async::AsyncPgConnection,
    asset_uuid: Uuid,
    asset_id: i32,
    patch: &crate::models::asset::ConfigPatch,
    key_changes: bool,
) -> Result<usize, diesel::result::Error> {
    use diesel_async::AsyncConnection;
    conn.transaction::<usize, diesel::result::Error, _>(|conn| {
        Box::pin(async move {
            let pinned =
                crate::models::asset::patch_connection_config(conn, asset_uuid, patch).await?;
            if pinned == 1 && key_changes {
                bump_dependents_of_gateway(conn, asset_id).await?;
            }
            Ok(pinned)
        })
    })
    .await
}

/// Write the anchors and the initial database into a
/// `connection_config` object, and remove the ones the route does not
/// carry: a key left behind would be an anchor nobody chose.
pub fn apply_config(config: &mut serde_json::Value, resolved: &ResolvedDbRoute) {
    if !config.is_object() {
        *config = serde_json::json!({});
    }
    let Some(obj) = config.as_object_mut() else {
        return;
    };
    for (key, value) in [
        (CONFIG_TLS_CA_PEM, resolved.tls_ca_pem.as_deref()),
        (CONFIG_TLS_CERT_PIN, resolved.tls_cert_pin.as_deref()),
        (CONFIG_DATABASE, resolved.database.as_deref()),
    ] {
        match value {
            Some(v) => {
                obj.insert(key.to_string(), serde_json::Value::String(v.to_string()));
            }
            None => {
                obj.remove(key);
            }
        }
    }
}

/// The route an asset row holds, with what its revision stands for.
/// `None` for an asset that is not a SQL asset; an error for a SQL
/// asset whose columns are not a route.
pub fn stored(asset: &Asset) -> Option<Result<ResolvedDbRoute, RouteError>> {
    if !asset.asset_type.is_sql() {
        return None;
    }
    let text = |key: &str| {
        asset
            .connection_config
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    Some(
        Route::from_columns(
            asset.db_route_mode.as_deref(),
            &asset.hostname,
            asset.ssh_gateway_asset_id,
            asset.db_tls_server_name.as_deref(),
        )
        .map(|route| ResolvedDbRoute {
            route,
            sql_role: asset.connection_username.clone(),
            tls_ca_pem: text(CONFIG_TLS_CA_PEM),
            tls_cert_pin: text(CONFIG_TLS_CERT_PIN),
            database: text(CONFIG_DATABASE),
        }),
    )
}

/// The revision to store after an update. A new asset starts at 1. An
/// update keeps the revision when nothing a connection is routed by
/// or trusts has changed, and moves it by one otherwise: mandates and
/// transports bound to the earlier revision then open nothing.
pub fn next_revision(
    previous: Option<(&ResolvedDbRoute, &str, i32, i32)>,
    new: &ResolvedDbRoute,
    hostname: &str,
    port: i32,
) -> i32 {
    let Some((old, old_host, old_port, old_revision)) = previous else {
        return 1;
    };
    let fingerprint = |r: &'_ ResolvedDbRoute, host: &'_ str, port: i32| -> bool {
        let a = RouteFingerprint {
            route: &old.route,
            hostname: old_host,
            port: old_port,
            sql_role: &old.sql_role,
            tls_ca_pem: old.tls_ca_pem.as_deref(),
            tls_cert_pin: old.tls_cert_pin.as_deref(),
        };
        let b = RouteFingerprint {
            route: &r.route,
            hostname: host,
            port,
            sql_role: &r.sql_role,
            tls_ca_pem: r.tls_ca_pem.as_deref(),
            tls_cert_pin: r.tls_cert_pin.as_deref(),
        };
        route_revision_must_change(&a, &b)
    };
    if fingerprint(new, hostname, port) {
        old_revision.max(0).saturating_add(1)
    } else {
        old_revision.max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA: &str = include_str!("../../../shared/tests/fixtures/db_test_ca.pem");

    fn direct() -> DbRouteFields {
        DbRouteFields {
            db_route_mode: Some("direct_tls".into()),
            db_tls_server_name: Some("db01.contoso.com".into()),
            db_role: Some("app".into()),
            ..DbRouteFields::default()
        }
    }

    fn tunnel() -> DbRouteFields {
        DbRouteFields {
            db_route_mode: Some("ssh_tls".into()),
            db_gateway_asset_uuid: Some(Uuid::nil().to_string()),
            ..direct()
        }
    }

    fn loopback() -> DbRouteFields {
        DbRouteFields {
            db_route_mode: Some("ssh_loopback".into()),
            db_gateway_asset_uuid: Some(Uuid::nil().to_string()),
            db_role: Some("app".into()),
            ..DbRouteFields::default()
        }
    }

    fn gateway() -> GatewayState {
        GatewayState {
            id: 7,
            asset_type: AssetType::Ssh,
            is_deleted: false,
            has_pinned_host_key: true,
            host_key_mismatch: false,
        }
    }

    #[test]
    fn the_three_routes_resolve() {
        let r = resolve(&direct(), "db01.contoso.com", None, false).expect("direct");
        assert_eq!(r.route.mode(), DbRouteMode::DirectTls);
        assert_eq!(r.sql_role, "app");
        assert_eq!(
            (r.tls_ca_pem, r.tls_cert_pin, r.database),
            (None, None, None)
        );

        let r = resolve(&tunnel(), "db01.contoso.com", Some(7), false).expect("ssh_tls");
        assert_eq!(r.route.gateway_asset_id(), Some(7));

        let r = resolve(&loopback(), "127.0.0.1", Some(7), false).expect("loopback");
        assert_eq!(r.route.mode(), DbRouteMode::SshLoopback);
        assert_eq!(r.route.tls_server_name(), None);
    }

    /// A form sends every input: blank ones are absent, so a direct
    /// route with an empty gateway field is still a direct route.
    #[test]
    fn blank_form_fields_are_absent_fields() {
        let fields = DbRouteFields {
            db_gateway_asset_uuid: Some("  ".into()),
            db_tls_ca_pem: Some(String::new()),
            db_tls_cert_pin: Some(" ".into()),
            db_database: Some(String::new()),
            ..direct()
        };
        let r = resolve(&fields, "db01.contoso.com", None, false).expect("direct");
        assert_eq!(
            (r.tls_ca_pem, r.tls_cert_pin, r.database),
            (None, None, None)
        );
        // But a blank mode is no mode.
        let fields = DbRouteFields {
            db_route_mode: Some(" ".into()),
            ..direct()
        };
        assert_eq!(
            resolve(&fields, "db01.contoso.com", None, false),
            Err(DbRouteRefusal::ModeRequired)
        );
    }

    #[test]
    fn attack_unknown_mode_is_rejected_not_defaulted() {
        for mode in ["tcp", "plain", "direct", "DIRECT_TLS", "ssh"] {
            let fields = DbRouteFields {
                db_route_mode: Some(mode.into()),
                ..direct()
            };
            assert_eq!(
                resolve(&fields, "db01.contoso.com", None, false),
                Err(DbRouteRefusal::Route(RouteError::UnknownMode)),
                "{mode}"
            );
        }
        let none = DbRouteFields {
            db_route_mode: None,
            ..direct()
        };
        assert_eq!(
            resolve(&none, "db01.contoso.com", None, false),
            Err(DbRouteRefusal::ModeRequired)
        );
    }

    #[test]
    fn attack_direct_route_to_the_bastion_itself_is_rejected() {
        for host in ["127.0.0.1", "::1", "localhost", "0.0.0.0", "fe80::1"] {
            assert_eq!(
                resolve(&direct(), host, None, false),
                Err(DbRouteRefusal::BastionLocalTarget),
                "{host}"
            );
            // The development flag lifts it, and only it.
            assert!(resolve(&direct(), host, None, true).is_ok(), "{host}");
        }
        // Through a gateway the address is the gateway's to interpret.
        assert!(resolve(&tunnel(), "127.0.0.1", Some(7), false).is_ok());
    }

    #[test]
    fn attack_loopback_route_with_tls_material_is_rejected() {
        for fields in [
            DbRouteFields {
                db_tls_server_name: Some("db01.contoso.com".into()),
                ..loopback()
            },
            DbRouteFields {
                db_tls_ca_pem: Some(CA.into()),
                ..loopback()
            },
            DbRouteFields {
                db_tls_cert_pin: Some("ab".repeat(32)),
                ..loopback()
            },
        ] {
            assert_eq!(
                resolve(&fields, "127.0.0.1", Some(7), false),
                Err(DbRouteRefusal::Route(RouteError::TlsNotAllowed))
            );
        }
        assert_eq!(
            resolve(&loopback(), "localhost", Some(7), false),
            Err(DbRouteRefusal::Route(RouteError::LoopbackLiteralRequired))
        );
    }

    #[test]
    fn anchors_are_checked_before_they_are_stored() {
        let good = DbRouteFields {
            db_tls_ca_pem: Some(format!("\n{CA}\n")),
            db_tls_cert_pin: Some(format!(" {} ", "ab".repeat(32))),
            db_database: Some(" appdb ".into()),
            ..direct()
        };
        let r = resolve(&good, "db01.contoso.com", None, false).expect("anchors");
        assert_eq!(r.tls_ca_pem.as_deref(), Some(CA.trim()));
        assert_eq!(r.tls_cert_pin.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(r.database.as_deref(), Some("appdb"));

        let bad_ca = DbRouteFields {
            db_tls_ca_pem: Some("not pem".into()),
            ..direct()
        };
        assert_eq!(
            resolve(&bad_ca, "db01.contoso.com", None, false),
            Err(DbRouteRefusal::Anchor(AnchorError::CaInvalid))
        );
        let bad_pin = DbRouteFields {
            db_tls_cert_pin: Some("SHA256:abcd".into()),
            ..direct()
        };
        assert_eq!(
            resolve(&bad_pin, "db01.contoso.com", None, false),
            Err(DbRouteRefusal::Anchor(AnchorError::PinInvalid))
        );
    }

    #[test]
    fn role_and_database_are_bounded() {
        let no_role = DbRouteFields {
            db_role: None,
            ..direct()
        };
        assert_eq!(
            resolve(&no_role, "db01.contoso.com", None, false),
            Err(DbRouteRefusal::RoleRequired)
        );
        for bad in ["a".repeat(65), "ro\nle".to_string(), "ro\0le".to_string()] {
            let fields = DbRouteFields {
                db_role: Some(bad.clone()),
                ..direct()
            };
            assert_eq!(
                resolve(&fields, "db01.contoso.com", None, false),
                Err(DbRouteRefusal::RoleInvalid),
                "{bad:?}"
            );
            let fields = DbRouteFields {
                db_database: Some(bad),
                ..direct()
            };
            assert_eq!(
                resolve(&fields, "db01.contoso.com", None, false),
                Err(DbRouteRefusal::DatabaseInvalid)
            );
        }
        let edge = DbRouteFields {
            db_role: Some("a".repeat(64)),
            ..direct()
        };
        assert!(resolve(&edge, "db01.contoso.com", None, false).is_ok());
    }

    #[test]
    fn route_fields_on_another_asset_are_refused_not_ignored() {
        assert_eq!(refuse_on_non_sql(&DbRouteFields::default()), Ok(()));
        for fields in [
            DbRouteFields {
                db_route_mode: Some("direct_tls".into()),
                ..Default::default()
            },
            DbRouteFields {
                db_role: Some("app".into()),
                ..Default::default()
            },
            DbRouteFields {
                db_tls_ca_pem: Some(String::new()),
                ..Default::default()
            },
        ] {
            assert_eq!(
                refuse_on_non_sql(&fields),
                Err(DbRouteRefusal::NotASqlAsset)
            );
        }
    }

    #[test]
    fn a_gateway_is_an_ssh_asset_with_an_approved_host_key() {
        assert_eq!(gateway().usable(), Ok(7));
        assert_eq!(
            GatewayState {
                asset_type: AssetType::Rdp,
                ..gateway()
            }
            .usable(),
            Err(DbRouteRefusal::GatewayNotSsh)
        );
        assert_eq!(
            GatewayState {
                asset_type: AssetType::Postgres,
                ..gateway()
            }
            .usable(),
            Err(DbRouteRefusal::GatewayNotSsh)
        );
        assert_eq!(
            GatewayState {
                has_pinned_host_key: false,
                ..gateway()
            }
            .usable(),
            Err(DbRouteRefusal::GatewayWithoutHostKey)
        );
        assert_eq!(
            GatewayState {
                host_key_mismatch: true,
                ..gateway()
            }
            .usable(),
            Err(DbRouteRefusal::GatewayHostKeyMismatch)
        );
    }

    /// A soft-deleted gateway answers like one that does not exist,
    /// whatever else its row still says.
    #[test]
    fn attack_soft_deleted_gateway_is_rejected() {
        assert_eq!(
            GatewayState {
                is_deleted: true,
                ..gateway()
            }
            .usable(),
            Err(DbRouteRefusal::GatewayUnknown)
        );
    }

    #[test]
    fn config_carries_the_anchors_of_the_route_and_no_leftover() {
        let mut config = serde_json::json!({
            "password": "v1:sealed",
            CONFIG_TLS_CA_PEM: "old ca",
            CONFIG_TLS_CERT_PIN: "old pin",
            CONFIG_DATABASE: "olddb",
        });
        let bare = resolve(&direct(), "db01.contoso.com", None, false).expect("direct");
        apply_config(&mut config, &bare);
        assert_eq!(config, serde_json::json!({"password": "v1:sealed"}));

        let full = DbRouteFields {
            db_tls_ca_pem: Some(CA.into()),
            db_tls_cert_pin: Some("ab".repeat(32)),
            db_database: Some("appdb".into()),
            ..direct()
        };
        let full = resolve(&full, "db01.contoso.com", None, false).expect("full");
        apply_config(&mut config, &full);
        assert_eq!(config[CONFIG_TLS_CA_PEM], CA.trim());
        assert_eq!(config[CONFIG_DATABASE], "appdb");
        assert_eq!(
            config["password"], "v1:sealed",
            "the credential is untouched"
        );
        // A config that is not an object is replaced by one.
        let mut odd = serde_json::json!("text");
        apply_config(&mut odd, &bare);
        assert_eq!(odd, serde_json::json!({}));
    }

    #[test]
    fn gateway_in_use_message_names_a_bounded_number_of_assets() {
        let dep = |n: usize| (Uuid::nil(), format!("pg-{n}"));
        let two: Vec<_> = (1..=2).map(dep).collect();
        assert_eq!(
            gateway_in_use_message(&two),
            "This asset is the SSH gateway of 2 SQL asset(s): pg-1, pg-2. Give them another \
             route before deleting it."
        );
        let many: Vec<_> = (1..=8).map(dep).collect();
        let text = gateway_in_use_message(&many);
        assert!(
            text.contains("8 SQL asset(s)") && text.contains("pg-5 and 3 more"),
            "{text}"
        );
        assert!(!text.contains("pg-6"));
    }

    #[test]
    fn revision_moves_exactly_when_routing_or_trust_changes() {
        let old = resolve(&direct(), "db01.contoso.com", None, false).expect("old");
        assert_eq!(next_revision(None, &old, "db01.contoso.com", 5432), 1);
        let prev = Some((&old, "db01.contoso.com", 5432, 4));
        // Nothing changed.
        assert_eq!(next_revision(prev, &old, "db01.contoso.com", 5432), 4);
        // Destination, port, role, name, anchors, gateway.
        assert_eq!(next_revision(prev, &old, "db02.contoso.com", 5432), 5);
        assert_eq!(next_revision(prev, &old, "db01.contoso.com", 5433), 5);
        let role = DbRouteFields {
            db_role: Some("admin".into()),
            ..direct()
        };
        let role = resolve(&role, "db01.contoso.com", None, false).expect("role");
        assert_eq!(next_revision(prev, &role, "db01.contoso.com", 5432), 5);
        let pinned = DbRouteFields {
            db_tls_cert_pin: Some("ab".repeat(32)),
            ..direct()
        };
        let pinned = resolve(&pinned, "db01.contoso.com", None, false).expect("pin");
        assert_eq!(next_revision(prev, &pinned, "db01.contoso.com", 5432), 5);
        let via = resolve(&tunnel(), "db01.contoso.com", Some(7), false).expect("via");
        assert_eq!(next_revision(prev, &via, "db01.contoso.com", 5432), 5);
        let other = resolve(&tunnel(), "db01.contoso.com", Some(8), false).expect("other");
        let prev_via = Some((&via, "db01.contoso.com", 5432, 9));
        assert_eq!(
            next_revision(prev_via, &other, "db01.contoso.com", 5432),
            10
        );
        // The initial database is not routing: it does not move it.
        let db = DbRouteFields {
            db_database: Some("appdb".into()),
            ..direct()
        };
        let db = resolve(&db, "db01.contoso.com", None, false).expect("db");
        assert_eq!(next_revision(prev, &db, "db01.contoso.com", 5432), 4);
        // A stored revision below 1 never stays below 1.
        let zero = Some((&old, "db01.contoso.com", 5432, 0));
        assert_eq!(next_revision(zero, &old, "db01.contoso.com", 5432), 1);
    }
}
