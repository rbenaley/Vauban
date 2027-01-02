//! SQL mandates, seen from the web tier.
//!
//! A mandate is the one-time secret a user gives to the SSH tunnel of
//! a SQL client (DBeaver, DataGrip, psql or mysql behind `ssh -L`) to
//! reach one SQL asset through the listener of vauban-proxy-db.
//!
//! What this module does, and what it leaves to others:
//!
//! - it draws the secret, shows it once, and keeps nothing of it;
//! - it asks vauban-access to create the mandate. vauban-access
//!   decides: it reads the asset, its route and its gateway again and
//!   evaluates the access rule for the engine of the asset. The web
//!   tier only passes the identity, the hash of the secret and the
//!   address of the browser;
//! - it tells vauban-proxy-db which address may reach the listener,
//!   and refuses to issue while that proxy is not ready;
//! - it keeps the mandate lists current over the notification socket.
//!
//! The secret and its hash never enter a log line, an audit event, a
//! broadcast or a database row written from here. The SQL credential
//! of the asset never passes through here at all.

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::db_mandate::{
    Engine, REVOKE_REASON_OWNER, REVOKE_REASON_POLICY, REVOKE_REASON_SUPERSEDED,
    REVOKE_REASON_SUPERVISOR, SSH_USERNAME,
};
use shared::messages::{AuditEventType, DbMandateDenial, DbSessionEnd, Message};
use uuid::Uuid;

use crate::AppState;
use crate::ipc::AuditEvent;
use crate::ipc::access::DbMandateIssue;
use crate::models::asset::TrustAnchorFlag;
use crate::models::session::SessionType;
use crate::services::broadcast::WsChannel;

type Conn = diesel_async::pooled_connection::deadpool::Object<diesel_async::AsyncPgConnection>;

/// Where a mandate is issued from. One place for now; the column is
/// there for the list to say it.
pub const ISSUED_FROM_ASSET_LIST: &str = "asset_list";

/// What the user is shown, once, after a mandate was created.
pub struct IssuedMandate {
    /// The secret. Shown once; not stored anywhere by the web tier.
    pub secret: String,
    pub mandate_uuid: String,
    /// End of the opening window.
    pub window_ends_at: DateTime<Utc>,
    /// Host name the SSH tunnel connects to.
    pub host: String,
    /// Port the SSH tunnel connects to.
    pub port: u16,
    /// SSH user name of the tunnel. A constant.
    pub username: &'static str,
    /// Fingerprint of the listener's host key, to compare with what
    /// the client shows at the first connection.
    pub host_key_fingerprint: Option<String>,
    pub engine: Engine,
    /// SQL role the proxy signs in with. The user types it as the SQL
    /// user name; its password stays in the vault.
    pub sql_role: Option<String>,
    /// Database the asset names, if any.
    pub database: Option<String>,
    /// SSH connections the mandate may hold open at once.
    pub max_transports: u32,
    /// Minutes a tunnel may stay without a SQL connection.
    pub idle_minutes: u32,
}

/// Why no mandate was created. Each variant has one constant sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueError {
    /// The SQL listener is off, or its configuration cannot be read.
    Disabled,
    /// The SQL proxy is not running or has not said it is ready.
    ServiceUnavailable,
    /// The address of the browser could not be determined.
    NoClientAddress,
    /// vauban-access refused, with its code.
    Denied(DbMandateDenial),
    /// vauban-access or the proxy could not be reached.
    Unavailable,
}

impl IssueError {
    /// The sentence shown to the user. Constant per cause: nothing
    /// received from another tier is interpolated.
    pub fn message(self) -> &'static str {
        match self {
            IssueError::Disabled => "SQL access is not enabled on this bastion.",
            IssueError::ServiceUnavailable => {
                "The SQL access service is not available. Try again in a moment."
            }
            IssueError::NoClientAddress => {
                "Your network address could not be determined. SQL access cannot be granted."
            }
            IssueError::Denied(DbMandateDenial::NotAllowed) => {
                "No access rule grants you SQL access to this asset."
            }
            IssueError::Denied(DbMandateDenial::ApprovalRequired) => {
                "SQL access to this asset requires an approval. Submit a request first."
            }
            IssueError::Denied(DbMandateDenial::AssetNotSql) => {
                "SQL access is available for MySQL, MariaDB and PostgreSQL assets only."
            }
            IssueError::Denied(DbMandateDenial::RouteInvalid) => {
                "The route to this database is not usable. An administrator must check the \
                 asset and, if it goes through an SSH gateway, the host key of that gateway."
            }
            IssueError::Denied(DbMandateDenial::BadRequest | DbMandateDenial::Internal)
            | IssueError::Unavailable => "SQL access could not be granted. Try again in a moment.",
        }
    }
}

/// Draw a fresh secret: 256 bits from the operating system.
pub fn draw_secret() -> String {
    use rand::RngCore;
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let secret = shared::db_mandate::format_secret(&random);
    random.fill(0);
    secret
}

/// Who asks for a mandate, and from where.
pub struct IssueRequest<'a> {
    pub user_uuid: &'a str,
    pub asset_uuid: &'a str,
    /// Address of the browser, as the web tier sees it.
    pub client_ip: std::net::IpAddr,
}

/// Whether a mandate issued now could be used: the listener is on and
/// its proxy said it is ready.
pub fn service_available(state: &AppState) -> bool {
    state.config.ssh.database.enabled && crate::ipc::proxy_db::is_available(state.proxy_db.as_ref())
}

/// Create a mandate.
///
/// The caller has already checked the CSRF token, the permission of
/// the engine and a fresh TOTP code. In order: the service must be
/// available, the secret is drawn, vauban-access creates the mandate
/// (or refuses), the proxy is told the address, the event is audited,
/// the lists are refreshed.
///
/// When the proxy cannot be told the address, the mandate is revoked
/// and its secret is not returned: a secret that opens nothing is not
/// shown.
pub async fn issue(
    state: &AppState,
    request: IssueRequest<'_>,
) -> Result<IssuedMandate, IssueError> {
    let database = &state.config.ssh.database;
    if !database.enabled {
        return Err(IssueError::Disabled);
    }
    let port = database.listen_port().map_err(|_| IssueError::Disabled)?;
    let Some(proxy) = state.proxy_db.as_ref().filter(|p| p.is_ready()) else {
        return Err(IssueError::ServiceUnavailable);
    };
    let client_ip = shared::db_mandate::canonical_ip(request.client_ip);
    if client_ip.is_unspecified() {
        return Err(IssueError::NoClientAddress);
    }
    let client_ip_text = client_ip.to_string();

    let secret = draw_secret();
    let Some(secret_hash) = shared::db_mandate::hash_secret(&secret) else {
        return Err(IssueError::Unavailable);
    };
    let prefix = shared::db_mandate::display_prefix(&secret).to_string();

    let issued = state
        .access_client
        .issue_db_mandate(DbMandateIssue {
            user_uuid: request.user_uuid,
            asset_uuid: request.asset_uuid,
            secret_hash: secret_hash.to_bytes(),
            secret_prefix: &prefix,
            client_ip: &client_ip_text,
        })
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "sql mandate: vauban-access unreachable");
            IssueError::Unavailable
        })?
        .map_err(IssueError::Denied)?;

    if proxy
        .announce_mandate(&issued.mandate_uuid, &client_ip_text, issued.window_ends_at)
        .is_err()
    {
        tracing::warn!(
            mandate_uuid = %issued.mandate_uuid,
            "sql mandate: address not announced to the proxy; revoking"
        );
        let _ = state
            .access_client
            .revoke_db_mandate(
                &issued.mandate_uuid,
                request.user_uuid,
                REVOKE_REASON_POLICY,
            )
            .await;
        broadcast_mandate(state, &issued.mandate_uuid).await;
        return Err(IssueError::ServiceUnavailable);
    }

    // What the window shows about the asset. Read after the decision,
    // for display: vauban-access has already validated the asset.
    let shown = match state.db_pool.get().await {
        Ok(mut conn) => shown_asset(&mut conn, request.asset_uuid).await,
        Err(_) => None,
    };
    let Some(shown) = shown else {
        // The mandate exists and its window cannot be rendered: it
        // must not stay usable.
        revoke(
            state,
            &issued.mandate_uuid,
            request.user_uuid,
            Revoker::Policy,
        )
        .await;
        return Err(IssueError::Unavailable);
    };

    crate::services::emit_audit(
        state,
        AuditEvent::new(
            AuditEventType::DbMandateIssued,
            serde_json::json!({
                "mandate_uuid": issued.mandate_uuid,
                "asset_uuid": request.asset_uuid,
                "engine": shown.engine.protocol(),
                "window_ends_at": issued.window_ends_at,
            })
            .to_string(),
        )
        .user(request.user_uuid.to_string())
        .ip(Some(client_ip)),
    );
    broadcast_mandate(state, &issued.mandate_uuid).await;

    Ok(IssuedMandate {
        secret,
        mandate_uuid: issued.mandate_uuid,
        window_ends_at: DateTime::from_timestamp(issued.window_ends_at, 0).unwrap_or_else(Utc::now),
        host: database.advertised_host.clone(),
        port,
        username: SSH_USERNAME,
        host_key_fingerprint: host_key_fingerprint(),
        engine: shown.engine,
        sql_role: shown.sql_role,
        database: shown.database,
        max_transports: database.max_transports_per_mandate,
        idle_minutes: database.transport_idle_minutes,
    })
}

/// What the mandate window says about the asset.
struct ShownAsset {
    engine: Engine,
    sql_role: Option<String>,
    database: Option<String>,
}

async fn shown_asset(conn: &mut Conn, asset_uuid: &str) -> Option<ShownAsset> {
    use crate::schema::assets;
    let uuid = Uuid::parse_str(asset_uuid).ok()?;
    let (asset_type, role, config): (crate::models::asset::AssetType, String, serde_json::Value) =
        assets::table
            .filter(assets::uuid.eq(uuid))
            .filter(assets::is_deleted.eq(false))
            .select((
                assets::asset_type,
                assets::connection_username,
                assets::connection_config,
            ))
            .first(conn)
            .await
            .ok()?;
    let non_empty = |value: &str| {
        let value = value.trim();
        (!value.is_empty()).then(|| value.to_string())
    };
    Some(ShownAsset {
        engine: asset_type.sql_engine()?,
        sql_role: non_empty(&role),
        database: config
            .get(shared::db_mandate::CONFIG_DATABASE)
            .and_then(|v| v.as_str())
            .and_then(non_empty),
    })
}

/// Fingerprint of the listener's host key, handed over by the
/// supervisor in the environment. Read once.
pub fn host_key_fingerprint() -> Option<String> {
    static FINGERPRINT: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    FINGERPRINT
        .get_or_init(|| {
            std::env::var(shared::db_mandate::env::HOST_KEY_FINGERPRINT)
                .ok()
                .filter(|f| crate::services::sftp_mandate::is_plausible_fingerprint(f))
        })
        .clone()
}

/// Who revokes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revoker {
    /// The owner of the mandate.
    Owner,
    /// A holder of `sessions:supervise`.
    Supervisor,
    /// The appliance, because what the mandate rested on was withdrawn.
    Policy,
}

impl Revoker {
    pub const fn reason(self) -> &'static str {
        match self {
            Revoker::Owner => REVOKE_REASON_OWNER,
            Revoker::Supervisor => REVOKE_REASON_SUPERVISOR,
            Revoker::Policy => REVOKE_REASON_POLICY,
        }
    }
}

/// Revoke a mandate: vauban-access marks it, the proxy forgets the
/// address and closes the tunnels opened with it and their SQL
/// connections.
///
/// Idempotent: revoking a mandate already revoked changes nothing and
/// returns `false`. The proxy is told in both cases, so a revocation
/// whose first push was lost still closes the tunnels.
pub async fn revoke(state: &AppState, mandate_uuid: &str, actor_uuid: &str, by: Revoker) -> bool {
    try_revoke(state, mandate_uuid, actor_uuid, by)
        .await
        .unwrap_or(false)
}

/// The revocation could not be recorded by vauban-access: the mandate
/// is still valid in the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeNotRecorded;

/// As [`revoke`], and says when vauban-access did not record it.
///
/// The proxy is told to close the tunnels either way: closing too much
/// is the safe side. But the caller must not report a success, since
/// the secret may still open a tunnel.
pub async fn try_revoke(
    state: &AppState,
    mandate_uuid: &str,
    actor_uuid: &str,
    by: Revoker,
) -> Result<bool, RevokeNotRecorded> {
    let recorded = state
        .access_client
        .revoke_db_mandate(mandate_uuid, actor_uuid, by.reason())
        .await;
    if let Some(ref proxy) = state.proxy_db {
        super::session_termination::not_told(mandate_uuid, proxy.revoke_mandate(mandate_uuid));
    }
    let revoked = match recorded {
        Ok(revoked) => revoked,
        Err(e) => {
            tracing::warn!(error = %e, mandate_uuid, "sql mandate: revoke not recorded");
            return Err(RevokeNotRecorded);
        }
    };
    if revoked {
        // Taken away whatever the audit says: sent again until it is written.
        crate::services::audit::correct_apart(
            state,
            AuditEvent::new(
                AuditEventType::DbMandateRevoked,
                serde_json::json!({
                    "mandate_uuid": mandate_uuid,
                    "reason": by.reason(),
                })
                .to_string(),
            )
            .user(actor_uuid.to_string()),
        );
        broadcast_mandate(state, mandate_uuid).await;
    }
    Ok(revoked)
}

/// Revoke every live mandate of a user, or of an asset, because what
/// they rested on was withdrawn. Returns how many were revoked.
///
/// Live means: its opening window is open, or a tunnel it opened is
/// still open. That includes a mandate a newer one replaced: its
/// secret is dead, its tunnels are not.
///
/// An error says that some may be left: asked again, it takes those only.
pub async fn revoke_for(
    state: &AppState,
    user_id: Option<i32>,
    asset_id: Option<i32>,
    actor_uuid: &str,
) -> Result<usize, String> {
    use crate::schema::{db_mandates as m, db_transports as t};
    if user_id.is_none() && asset_id.is_none() {
        return Ok(0);
    }
    let holding_a_tunnel = t::table
        .filter(t::mandate_id.is_not_null())
        .filter(t::closed_at.is_null())
        .select(t::mandate_id.assume_not_null());
    let mut query = m::table
        .filter(
            m::revoked_at
                .is_null()
                .and(m::window_ends_at.gt(Utc::now()))
                .or(m::id.eq_any(holding_a_tunnel)),
        )
        .select(m::uuid)
        .into_boxed();
    if let Some(user_id) = user_id {
        query = query.filter(m::user_id.eq(user_id));
    }
    if let Some(asset_id) = asset_id {
        query = query.filter(m::asset_id.eq(asset_id));
    }
    // Given back before vauban-access is asked anything.
    let live: Vec<Uuid> = {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        query.load(&mut conn).await.map_err(|e| e.to_string())?
    };
    let (mut revoked, mut left) = (0, 0);
    for uuid in live {
        match try_revoke(state, &uuid.to_string(), actor_uuid, Revoker::Policy).await {
            Ok(true) => revoked += 1,
            Ok(false) => {}
            Err(RevokeNotRecorded) => left += 1,
        }
    }
    match left {
        0 => Ok(revoked),
        left => Err(format!("{left} SQL mandates not recorded as revoked")),
    }
}

/// What a row of the asset list offers for SQL access.
///
/// Resolved per user and per asset from the access rules that name the
/// engine of the asset. It only drives the display: vauban-access
/// decides again when a mandate is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SqlButton {
    /// Nothing: not a SQL asset, listener off, no permission for the
    /// engine, or no rule grants it.
    #[default]
    Hidden,
    /// A rule grants the engine and wants an approval the user does
    /// not hold: the button files a request for that engine.
    Request,
    /// The user can ask for a mandate now.
    Available,
    /// The user could ask for a mandate, and the SQL proxy is not
    /// ready: no button, a line that says so.
    ServiceUnavailable,
}

impl SqlButton {
    pub fn is_available(&self) -> bool {
        matches!(self, SqlButton::Available)
    }

    pub fn needs_request(&self) -> bool {
        matches!(self, SqlButton::Request)
    }

    pub fn is_service_unavailable(&self) -> bool {
        matches!(self, SqlButton::ServiceUnavailable)
    }
}

/// For each SQL asset shown to `user_id`: what its row offers.
///
/// `assets` pairs an asset with its engine; `engines_allowed` says
/// which engines the caller holds the permission for. An asset is
/// offered SQL access when an active access rule, inside its validity
/// dates, names **its engine** for one of the user's groups and one of
/// the asset's groups (or the virtual "all assets" group). A rule for
/// the other engine offers nothing. When one of those rules wants an
/// approval and the user holds no live approval **of that engine**,
/// the button files a request.
pub async fn asset_buttons(
    conn: &mut Conn,
    user_id: i32,
    assets: &[(i32, Engine)],
    engines_allowed: &[Engine],
    service_available: bool,
) -> std::collections::HashMap<i32, SqlButton> {
    use crate::schema::{access_rules, asset_asset_groups, proxy_sessions, user_groups};
    use std::collections::{HashMap, HashSet};

    let mut out = HashMap::new();
    let now = Utc::now();
    let virtual_id = crate::services::virtual_group::virtual_asset_group_id();
    for &engine in engines_allowed {
        let asset_ids: Vec<i32> = assets
            .iter()
            .filter(|(_, e)| *e == engine)
            .map(|(id, _)| *id)
            .collect();
        if asset_ids.is_empty() {
            continue;
        }
        // (asset group, requires approval) of the user's rules that
        // name this engine.
        let rules: Vec<(i32, bool)> = access_rules::table
            .inner_join(
                user_groups::table.on(user_groups::group_id.eq(access_rules::user_group_id)),
            )
            .filter(user_groups::user_id.eq(user_id))
            .filter(access_rules::is_active.eq(true))
            .filter(
                access_rules::valid_from
                    .is_null()
                    .or(access_rules::valid_from.le(now)),
            )
            .filter(
                access_rules::valid_until
                    .is_null()
                    .or(access_rules::valid_until.ge(now)),
            )
            .filter(
                access_rules::allowed_protocols.contains(vec![Some(engine.protocol().to_string())]),
            )
            .select((access_rules::asset_group_id, access_rules::require_approval))
            .load(conn)
            .await
            .unwrap_or_default();
        if rules.is_empty() {
            continue;
        }
        let memberships: Vec<(i32, i32)> = asset_asset_groups::table
            .filter(asset_asset_groups::asset_id.eq_any(&asset_ids))
            .select((
                asset_asset_groups::asset_id,
                asset_asset_groups::asset_group_id,
            ))
            .load(conn)
            .await
            .unwrap_or_default();
        let approved: HashSet<i32> = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(user_id))
            .filter(proxy_sessions::session_type.eq(session_type_of(engine)))
            .filter(proxy_sessions::status.eq("approved"))
            .filter(
                proxy_sessions::expires_at
                    .is_null()
                    .or(proxy_sessions::expires_at.gt(now)),
            )
            .filter(proxy_sessions::asset_id.eq_any(&asset_ids))
            .select(proxy_sessions::asset_id)
            .load::<i32>(conn)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();

        for asset_id in asset_ids {
            let groups: HashSet<i32> = memberships
                .iter()
                .filter(|(a, _)| *a == asset_id)
                .map(|(_, g)| *g)
                .chain(std::iter::once(virtual_id))
                .collect();
            let granting: Vec<bool> = rules
                .iter()
                .filter(|(group, _)| groups.contains(group))
                .map(|(_, approval)| *approval)
                .collect();
            if granting.is_empty() {
                continue;
            }
            // Same aggregation as vauban-access: one granting rule
            // that wants an approval is enough to want one.
            let needs_approval = granting.iter().any(|a| *a);
            let button = if needs_approval && !approved.contains(&asset_id) {
                // A request can be filed while the proxy is down: it
                // opens nothing by itself.
                SqlButton::Request
            } else if service_available {
                SqlButton::Available
            } else {
                SqlButton::ServiceUnavailable
            };
            out.insert(asset_id, button);
        }
    }
    out
}

/// The session type an approval of this engine is filed under.
pub const fn session_type_of(engine: Engine) -> SessionType {
    match engine {
        Engine::Mysql => SessionType::Mysql,
        Engine::Postgres => SessionType::Postgres,
    }
}

/// One mandate, as the lists show it. No secret, no hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MandateRow {
    pub uuid: Uuid,
    pub owner_uuid: Uuid,
    pub owner_username: String,
    pub asset_name: String,
    /// `mysql` or `postgres`.
    pub protocol: String,
    /// The first characters of the secret, for the user to tell their
    /// mandates apart.
    pub secret_prefix: String,
    pub client_ip: String,
    pub issued_at: DateTime<Utc>,
    pub window_ends_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoke_reason: Option<String>,
    pub last_used_at: Option<DateTime<Utc>>,
    /// SSH tunnels open with this mandate now.
    pub open_transports: i64,
    /// SQL connections open inside those tunnels now.
    pub open_connections: i64,
}

/// What a mandate can still do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MandateState {
    /// New tunnels can be opened.
    Open,
    /// The opening window is over; tunnels already open go on.
    WindowClosed,
    /// A newer mandate replaced it: its secret opens nothing, the
    /// tunnels it opened go on.
    Replaced,
    Revoked,
}

impl MandateRow {
    pub fn state_at(&self, now: DateTime<Utc>) -> MandateState {
        match (self.revoked_at, self.revoke_reason.as_deref()) {
            (Some(_), Some(REVOKE_REASON_SUPERSEDED)) => MandateState::Replaced,
            (Some(_), _) => MandateState::Revoked,
            (None, _) if now >= self.window_ends_at => MandateState::WindowClosed,
            (None, _) => MandateState::Open,
        }
    }

    pub fn state(&self) -> MandateState {
        self.state_at(Utc::now())
    }

    pub fn is_open(&self) -> bool {
        self.state() == MandateState::Open
    }

    /// Whether anything of this mandate is still alive: its secret, or
    /// a tunnel it opened.
    pub fn is_live(&self) -> bool {
        self.is_open() || self.open_transports > 0
    }

    /// A mandate that can still open a tunnel, or still holds one, is
    /// worth revoking. A replaced mandate with tunnels is one of them.
    pub fn can_revoke(&self) -> bool {
        match self.state() {
            MandateState::Open => true,
            MandateState::WindowClosed | MandateState::Replaced => self.open_transports > 0,
            MandateState::Revoked => false,
        }
    }

    pub fn is_ended(&self) -> bool {
        self.state() == MandateState::Revoked
    }

    pub fn state_label(&self) -> &'static str {
        match self.state() {
            MandateState::Open => "Open",
            MandateState::WindowClosed => "Window closed",
            MandateState::Replaced => "Replaced",
            MandateState::Revoked => "Revoked",
        }
    }

    pub fn state_class(&self) -> &'static str {
        match self.state() {
            MandateState::Open => {
                "bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300"
            }
            MandateState::WindowClosed | MandateState::Replaced => {
                "bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300"
            }
            MandateState::Revoked => "bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-300",
        }
    }

    pub fn engine_label(&self) -> &'static str {
        match Engine::from_protocol(&self.protocol) {
            Some(Engine::Mysql) => "MySQL / MariaDB",
            Some(Engine::Postgres) => "PostgreSQL",
            None => "SQL",
        }
    }

    pub fn revoke_reason_label(&self) -> &'static str {
        match self.revoke_reason.as_deref() {
            Some(REVOKE_REASON_OWNER) => "by its owner",
            Some(REVOKE_REASON_SUPERVISOR) => "by a supervisor",
            Some(REVOKE_REASON_SUPERSEDED) => "by a newer one",
            Some(REVOKE_REASON_POLICY) => "access withdrawn",
            _ => "",
        }
    }
}

type MandateTuple = (
    i32,
    Uuid,
    Uuid,
    String,
    String,
    String,
    String,
    ipnetwork::IpNetwork,
    DateTime<Utc>,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<String>,
    Option<DateTime<Utc>>,
);

/// Most recent mandates shown per list.
pub const LIST_LIMIT: i64 = 200;

/// Which mandates to list.
#[derive(Debug, Clone, Copy)]
pub enum Scope {
    /// The mandates of one user.
    Owner(i32),
    /// Every mandate (holders of `sessions:supervise`).
    All,
    /// One mandate, by identifier.
    One(Uuid),
}

/// Load mandates for a list, newest first: every one, whatever its
/// state.
pub async fn list(conn: &mut Conn, scope: Scope) -> Vec<MandateRow> {
    load_mandates(conn, scope, false).await
}

/// Load the mandates the SQL access page shows: those of which
/// something is still alive. A mandate is listed while its opening
/// window is open and it is not revoked, or while a tunnel it opened
/// is still open, whatever happened to its secret since. The rest is
/// history: it stays in the database and is not listed.
pub async fn list_usable(conn: &mut Conn, scope: Scope) -> Vec<MandateRow> {
    load_mandates(conn, scope, true).await
}

async fn load_mandates(conn: &mut Conn, scope: Scope, usable_only: bool) -> Vec<MandateRow> {
    use crate::schema::{assets, db_mandates as m, db_transports as t, proxy_sessions, users};

    let mut query = m::table
        .inner_join(users::table.on(users::id.eq(m::user_id)))
        .inner_join(assets::table.on(assets::id.eq(m::asset_id)))
        .select((
            m::id,
            m::uuid,
            users::uuid,
            users::username,
            assets::name,
            m::protocol,
            m::secret_prefix,
            m::allowed_ip,
            m::issued_at,
            m::window_ends_at,
            m::revoked_at,
            m::revoke_reason,
            m::last_used_at,
        ))
        .order(m::issued_at.desc())
        .limit(LIST_LIMIT)
        .into_boxed();
    query = match scope {
        Scope::Owner(user_id) => query.filter(m::user_id.eq(user_id)),
        Scope::All => query,
        Scope::One(uuid) => query.filter(m::uuid.eq(uuid)),
    };
    if usable_only {
        let holding_a_tunnel = t::table
            .filter(t::mandate_id.is_not_null())
            .filter(t::closed_at.is_null())
            .select(t::mandate_id.assume_not_null());
        query = query.filter(
            m::revoked_at
                .is_null()
                .and(m::window_ends_at.gt(Utc::now()))
                .or(m::id.eq_any(holding_a_tunnel)),
        );
    }
    let rows: Vec<MandateTuple> = match query.load(conn).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "sql mandates: list query failed");
            return Vec::new();
        }
    };
    if rows.is_empty() {
        return Vec::new();
    }

    let ids: Vec<i32> = rows.iter().map(|r| r.0).collect();
    let tunnels: Vec<(Option<i32>, i64)> = t::table
        .filter(t::mandate_id.eq_any(&ids))
        .filter(t::closed_at.is_null())
        .group_by(t::mandate_id)
        .select((t::mandate_id, diesel::dsl::count_star()))
        .load(conn)
        .await
        .unwrap_or_default();
    let connections: Vec<(Option<i32>, i64)> = proxy_sessions::table
        .filter(proxy_sessions::db_mandate_id.eq_any(&ids))
        .filter(proxy_sessions::status.eq_any(["connecting", "active"]))
        .group_by(proxy_sessions::db_mandate_id)
        .select((proxy_sessions::db_mandate_id, diesel::dsl::count_star()))
        .load(conn)
        .await
        .unwrap_or_default();
    let count = |counts: &[(Option<i32>, i64)], id: i32| {
        counts
            .iter()
            .find(|(mandate, _)| *mandate == Some(id))
            .map_or(0, |(_, n)| *n)
    };

    rows.into_iter()
        .map(|r| MandateRow {
            open_transports: count(&tunnels, r.0),
            open_connections: count(&connections, r.0),
            uuid: r.1,
            owner_uuid: r.2,
            owner_username: r.3,
            asset_name: r.4,
            protocol: r.5,
            secret_prefix: r.6,
            client_ip: r.7.ip().to_string(),
            issued_at: r.8,
            window_ends_at: r.9,
            revoked_at: r.10,
            revoke_reason: r.11,
            last_used_at: r.12,
        })
        .collect()
}

/// The owner of a mandate, if it exists.
pub async fn owner_of(conn: &mut Conn, mandate_uuid: Uuid) -> Option<Uuid> {
    use crate::schema::{db_mandates as m, users};
    m::table
        .inner_join(users::table.on(users::id.eq(m::user_id)))
        .filter(m::uuid.eq(mandate_uuid))
        .select(users::uuid)
        .first::<Uuid>(conn)
        .await
        .ok()
}

/// Tell the lists that a mandate changed: the owner's list and the
/// supervision view each reload their rows.
///
/// What goes over the socket is a reload signal, not a row. It names
/// no mandate and carries no data, so it cannot leak a secret, a hash,
/// or another user's mandate; each viewer then fetches its rows,
/// rendered with its own time zone and under its own permissions.
pub async fn broadcast_mandate(state: &AppState, mandate_uuid: &str) {
    use crate::templates::accounts::db_mandates::refresh_signal;
    let Ok(uuid) = Uuid::parse_str(mandate_uuid) else {
        return;
    };
    let owner = match state.db_pool.get().await {
        Ok(mut conn) => owner_of(&mut conn, uuid).await,
        Err(_) => None,
    };
    if let Some(owner) = owner {
        let channel = WsChannel::UserDbMandates(owner.to_string());
        let _ = state
            .broadcast
            .send_raw(&channel.as_str(), refresh_signal(false).to_string())
            .await;
    }
    let _ = state
        .broadcast
        .send_raw(
            &WsChannel::AdminDbMandates.as_str(),
            refresh_signal(true).to_string(),
        )
        .await;
}

/// The status of the row of a SQL connection that ended.
///
/// A connection the proxy never established (`was_active` false) is
/// failed, whatever ended it: its row was created by vauban-access
/// and nothing was ever served on it.
pub fn closed_status(end: DbSessionEnd, was_active: bool) -> &'static str {
    if !was_active || end.is_failure() {
        return "failed";
    }
    match end {
        DbSessionEnd::ClientClosed | DbSessionEnd::EngineClosed => "disconnected",
        DbSessionEnd::Deadline => "expired",
        DbSessionEnd::Terminated | DbSessionEnd::TransportClosed => "terminated",
        // Failures were returned above; a closed set has no default.
        DbSessionEnd::RouteRefused
        | DbSessionEnd::EngineRefused
        | DbSessionEnd::JournalLost
        | DbSessionEnd::GatewayIdentityRefused
        | DbSessionEnd::EngineIdentityRefused
        | DbSessionEnd::Internal => "failed",
    }
}

/// The sentence shown for the end of a SQL connection. Constant per
/// code: nothing the proxy or an engine wrote is shown.
pub fn end_sentence(end: DbSessionEnd) -> &'static str {
    match end {
        DbSessionEnd::ClientClosed => "The client closed the connection.",
        DbSessionEnd::EngineClosed => "The database closed the connection.",
        DbSessionEnd::RouteRefused => "The route to the database could not be established.",
        DbSessionEnd::EngineRefused => "The database connection was refused.",
        DbSessionEnd::Deadline => "The maximum duration of the connection was reached.",
        DbSessionEnd::Terminated => "The connection was terminated.",
        DbSessionEnd::TransportClosed => "The tunnel that carried the connection ended.",
        DbSessionEnd::JournalLost => "The journal of the connection could not be written.",
        DbSessionEnd::Internal => "The connection ended on an internal error.",
        DbSessionEnd::GatewayIdentityRefused => {
            "The gateway did not present its accepted host key."
        }
        DbSessionEnd::EngineIdentityRefused => {
            "The database did not present the accepted certificate."
        }
    }
}

/// The row of one SQL connection, as the proxy may name it: a row
/// vauban-access created for a mandate, of a SQL protocol, still
/// open. The proxy names a session identifier; it cannot touch a row
/// of another protocol, a request, or a row already closed.
async fn open_sql_row(
    conn: &mut crate::db::DbConnection,
    session_id: &str,
) -> Option<(i32, String, Option<Uuid>)> {
    use crate::schema::{db_mandates as m, proxy_sessions as ps};
    let uuid = Uuid::parse_str(session_id).ok()?;
    ps::table
        .left_join(m::table.on(m::id.nullable().eq(ps::db_mandate_id)))
        .filter(ps::uuid.eq(uuid))
        .filter(ps::db_mandate_id.is_not_null())
        .filter(ps::session_type.eq_any(Engine::ALL.map(Engine::protocol)))
        .filter(ps::status.eq_any(["connecting", "active"]))
        .select((ps::id, ps::status, m::uuid.nullable()))
        .first(conn)
        .await
        .ok()
}

/// The row of a SQL connection whatever its status: its identifier,
/// its engine, and whether it already names a journal. Same limits as
/// [`open_sql_row`]: a SQL protocol, linked to a mandate.
async fn sql_row(
    conn: &mut crate::db::DbConnection,
    session_id: &str,
) -> Option<(i32, SessionType, Option<String>, bool)> {
    use crate::schema::proxy_sessions as ps;
    let uuid = Uuid::parse_str(session_id).ok()?;
    ps::table
        .filter(ps::uuid.eq(uuid))
        .filter(ps::db_mandate_id.is_not_null())
        .filter(ps::session_type.eq_any(Engine::ALL.map(Engine::protocol)))
        .select((
            ps::id,
            ps::session_type,
            ps::recording_path,
            ps::recording_finalized_at.is_not_null(),
        ))
        .first(conn)
        .await
        .ok()
}

/// The proxy started the journal of a SQL connection: the row names
/// it. `true` when a row changed.
///
/// The directory is named by the proxy; it is used only when it is
/// the directory of that very session (`YYYY/MM/<session>`). The row
/// is written whatever its status, once: a connection terminated from
/// the web tier a moment earlier still names its journal, and a
/// journal already named is not renamed.
pub async fn session_recorded(state: &AppState, session_id: &str, recording_dir: &str) -> bool {
    use crate::schema::proxy_sessions as ps;
    if !state.config.recording.database_recording_enabled()
        || !crate::services::sftp_mandate::is_recording_dir_of(recording_dir, session_id)
    {
        tracing::warn!(session_id, "sql: journal location refused");
        return false;
    }
    let Ok(mut conn) = state.db_pool.get().await else {
        return false;
    };
    let Some((row_id, session_type, path, _)) = sql_row(&mut conn, session_id).await else {
        tracing::warn!(
            session_id,
            "sql: journal of a connection unknown to the database"
        );
        return false;
    };
    let Some(engine) = session_type.sql_engine() else {
        return false;
    };
    if path.is_some() {
        return false;
    }
    let recording_path = format!(
        "{}/{}/",
        state.config.recording.storage_path.trim_end_matches('/'),
        recording_dir
    );
    diesel::update(
        ps::table
            .filter(ps::id.eq(row_id))
            .filter(ps::recording_path.is_null()),
    )
    .set((
        ps::is_recorded.eq(true),
        ps::recording_path.eq(Some(recording_path)),
        ps::recording_format.eq(Some(engine.recording_format())),
    ))
    .execute(&mut conn)
    .await
    .unwrap_or(0)
        == 1
}

/// The journal of a SQL connection could not be written to its end:
/// its recording is marked incomplete, for good. `true` when the
/// session is a SQL connection.
///
/// The SQL proxy names a session identifier; only the row of a SQL
/// connection can be marked this way.
pub async fn session_recording_lost(state: &AppState, session_id: &str) -> bool {
    let Ok(mut conn) = state.db_pool.get().await else {
        return false;
    };
    if sql_row(&mut conn, session_id).await.is_none() {
        tracing::warn!(
            session_id,
            "sql: journal loss of a connection unknown to the database"
        );
        return false;
    }
    drop(conn);
    crate::services::recording_loss::mark_session_recording_lossy(&state.db_pool, session_id).await;
    true
}

/// A SQL connection is established: its row becomes active. `true`
/// when a row changed.
pub async fn session_opened(state: &AppState, session_id: &str) -> bool {
    use crate::schema::proxy_sessions as ps;
    let Ok(mut conn) = state.db_pool.get().await else {
        return false;
    };
    let Some((row_id, status, mandate)) = open_sql_row(&mut conn, session_id).await else {
        tracing::warn!(session_id, "sql: opened connection unknown to the database");
        return false;
    };
    if status != "connecting" {
        return false;
    }
    let updated = diesel::update(
        ps::table
            .filter(ps::id.eq(row_id))
            .filter(ps::status.eq("connecting")),
    )
    .set((
        ps::status.eq("active"),
        ps::connected_at.eq(Some(Utc::now())),
    ))
    .execute(&mut conn)
    .await
    .unwrap_or(0);
    drop(conn);
    crate::services::session_termination::broadcast_session_list_updates(state).await;
    if let Some(mandate) = mandate {
        broadcast_mandate(state, &mandate.to_string()).await;
    }
    updated == 1
}

/// A SQL connection ended: its row is closed, once, with its volume
/// and a constant sentence. `true` when a row changed.
pub async fn session_closed(
    state: &AppState,
    session_id: &str,
    end: DbSessionEnd,
    bytes_to_engine: u64,
    bytes_to_client: u64,
) -> bool {
    use crate::schema::proxy_sessions as ps;
    let Ok(mut conn) = state.db_pool.get().await else {
        return false;
    };
    // Seen from the bastion: received from the client, sent to it. Counted once,
    // whoever closed the row: a connection an operator ended carried as much.
    if let Ok(uuid) = Uuid::parse_str(session_id)
        && let Err(e) = diesel::update(
            ps::table
                .filter(ps::uuid.eq(uuid))
                .filter(ps::db_mandate_id.is_not_null())
                .filter(ps::bytes_received.eq(0))
                .filter(ps::bytes_sent.eq(0)),
        )
        .set((
            ps::bytes_received.eq(i64::try_from(bytes_to_engine).unwrap_or(i64::MAX)),
            ps::bytes_sent.eq(i64::try_from(bytes_to_client).unwrap_or(i64::MAX)),
        ))
        .execute(&mut conn)
        .await
    {
        tracing::warn!(session_id, error = %e, "sql: bytes of a connection not counted");
    }
    // The journal is sealed when the connection ends, whoever closed
    // the row: its integrity is read back after the grace period.
    if let Some((row_id, _, Some(_), false)) = sql_row(&mut conn, session_id).await {
        std::mem::drop(crate::services::recording_hydrator::enqueue_hydration(
            state,
            row_id,
            std::time::Duration::from_secs(state.config.recording.hydration_enqueue_delay_secs),
        ));
    }
    let Some((row_id, status, mandate)) = open_sql_row(&mut conn, session_id).await else {
        // Already closed (terminated from the web tier, swept), or
        // not a SQL connection: nothing is written.
        tracing::debug!(session_id, "sql: closed connection has no open row");
        return false;
    };
    drop(conn);
    let refused = match end {
        DbSessionEnd::GatewayIdentityRefused => Some(TrustAnchorFlag::SshHostKeyMismatch),
        DbSessionEnd::EngineIdentityRefused => Some(TrustAnchorFlag::SqlServerCertMismatch),
        _ => None,
    };
    if let Some(flag) = refused {
        crate::services::target_identity::mark_target_of(state, session_id, flag).await;
    }
    let Ok(mut conn) = state.db_pool.get().await else {
        return false;
    };
    let was_active = status == "active";
    let updated = diesel::update(
        ps::table
            .filter(ps::id.eq(row_id))
            .filter(ps::status.eq_any(["connecting", "active"])),
    )
    .set((
        ps::status.eq(closed_status(end, was_active)),
        ps::disconnected_at.eq(Some(Utc::now())),
        ps::termination_reason.eq(Some(end_sentence(end))),
    ))
    .execute(&mut conn)
    .await
    .unwrap_or(0);
    drop(conn);
    crate::services::session_termination::broadcast_session_list_updates(state).await;
    if let Some(mandate) = mandate {
        broadcast_mandate(state, &mandate.to_string()).await;
    }
    updated == 1
}

/// What the SQL proxy reports besides its own state.
///
/// A transport was opened with a mandate, or one ended: the lists of
/// that mandate reload, so the count of open tunnels is current. The
/// row of a transport is written by vauban-access, which the proxy
/// tells itself; nothing is written from here for it.
///
/// A SQL connection got its journal, was established, or ended: its
/// row is written here, and only if it is the row of a SQL connection.
/// A report that names anything else writes nothing.
pub async fn on_proxy_event(state: &AppState, message: Message) {
    match message {
        Message::DbTransportOpened { mandate_uuid, .. }
        | Message::DbTransportClosed { mandate_uuid, .. } => {
            broadcast_mandate(state, &mandate_uuid).await;
        }
        Message::DbSessionRecorded {
            session_id,
            recording_dir,
        } => {
            session_recorded(state, &session_id, &recording_dir).await;
        }
        Message::RecordingLossObserved { session_id } => {
            session_recording_lost(state, &session_id).await;
        }
        Message::DbSessionOpened { session_id, .. } => {
            session_opened(state, &session_id).await;
        }
        Message::DbSessionClosed {
            session_id,
            end,
            bytes_to_engine,
            bytes_to_client,
            ..
        } => {
            session_closed(state, &session_id, end, bytes_to_engine, bytes_to_client).await;
        }
        _ => tracing::debug!("unhandled message from the SQL proxy"),
    }
}

/// Signal the lists for the mandates whose opening window ended since
/// `since`, so they show "Window closed" without a reload.
pub async fn broadcast_closed_windows(state: &AppState, since: DateTime<Utc>, now: DateTime<Utc>) {
    use crate::schema::db_mandates as m;
    let Ok(mut conn) = state.db_pool.get().await else {
        return;
    };
    let ended: Vec<Uuid> = m::table
        .filter(m::revoked_at.is_null())
        .filter(m::window_ends_at.gt(since))
        .filter(m::window_ends_at.le(now))
        .select(m::uuid)
        .limit(LIST_LIMIT)
        .load(&mut conn)
        .await
        .unwrap_or_default();
    drop(conn);
    for uuid in ended {
        broadcast_mandate(state, &uuid.to_string()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_status_and_sentence_for_each_end() {
        for end in DbSessionEnd::ALL {
            // Never established: failed, whatever ended it.
            assert_eq!(closed_status(end, false), "failed", "{end:?}");
            let status = closed_status(end, true);
            assert!(
                ["disconnected", "expired", "terminated", "failed"].contains(&status),
                "{end:?}"
            );
            assert_eq!(status == "failed", end.is_failure(), "{end:?}");
            let sentence = end_sentence(end);
            assert!(sentence.ends_with('.') && sentence.len() <= 80, "{end:?}");
        }
        assert_eq!(
            closed_status(DbSessionEnd::ClientClosed, true),
            "disconnected"
        );
        assert_eq!(
            closed_status(DbSessionEnd::EngineClosed, true),
            "disconnected"
        );
        assert_eq!(closed_status(DbSessionEnd::Deadline, true), "expired");
        assert_eq!(closed_status(DbSessionEnd::Terminated, true), "terminated");
        assert_eq!(
            closed_status(DbSessionEnd::TransportClosed, true),
            "terminated"
        );
    }

    fn row() -> MandateRow {
        let now = Utc::now();
        MandateRow {
            uuid: Uuid::new_v4(),
            owner_uuid: Uuid::new_v4(),
            owner_username: "alice".into(),
            asset_name: "pg-01".into(),
            protocol: "postgres".into(),
            secret_prefix: "vbd_0a1b".into(),
            client_ip: "192.0.2.10".into(),
            issued_at: now,
            window_ends_at: now + chrono::Duration::minutes(15),
            revoked_at: None,
            revoke_reason: None,
            last_used_at: None,
            open_transports: 0,
            open_connections: 0,
        }
    }

    #[test]
    fn secret_is_of_the_sql_family() {
        let secret = draw_secret();
        assert!(shared::db_mandate::is_well_formed_secret(&secret));
        assert!(!shared::sftp_mandate::is_well_formed_secret(&secret));
        assert_ne!(secret, draw_secret());
    }

    #[test]
    fn every_refusal_has_a_sentence_that_names_no_internal() {
        let mut errors = vec![
            IssueError::Disabled,
            IssueError::ServiceUnavailable,
            IssueError::NoClientAddress,
            IssueError::Unavailable,
        ];
        errors.extend(DbMandateDenial::ALL.iter().map(|d| IssueError::Denied(*d)));
        for error in errors {
            let message = error.message();
            assert!(!message.is_empty(), "{error:?}");
            for word in ["vauban-access", "proxy", "IPC", "hash", "panic", "sql:"] {
                assert!(!message.contains(word), "{error:?}: {message}");
            }
        }
        // Not allowed and approval required are told apart: the second
        // one has something the user can do.
        assert_ne!(
            IssueError::Denied(DbMandateDenial::NotAllowed).message(),
            IssueError::Denied(DbMandateDenial::ApprovalRequired).message()
        );
        // A malformed request and an internal failure are not.
        assert_eq!(
            IssueError::Denied(DbMandateDenial::BadRequest).message(),
            IssueError::Denied(DbMandateDenial::Internal).message()
        );
    }

    #[test]
    fn state_follows_the_window_and_the_revocation() {
        let now = Utc::now();
        let mut m = row();
        assert_eq!(m.state_at(now), MandateState::Open);
        assert_eq!(
            m.state_at(now + chrono::Duration::minutes(16)),
            MandateState::WindowClosed
        );
        // The window ends at its last instant, not after it.
        assert_eq!(m.state_at(m.window_ends_at), MandateState::WindowClosed);
        m.revoked_at = Some(now);
        m.revoke_reason = Some(REVOKE_REASON_OWNER.into());
        assert_eq!(m.state_at(now), MandateState::Revoked);
        m.revoke_reason = Some(REVOKE_REASON_SUPERSEDED.into());
        assert_eq!(m.state_at(now), MandateState::Replaced);
    }

    #[test]
    fn a_mandate_is_revocable_while_something_of_it_is_alive() {
        let now = Utc::now();
        let mut m = row();
        assert!(m.can_revoke(), "open window");

        m.window_ends_at = now - chrono::Duration::minutes(1);
        assert!(!m.can_revoke(), "window closed, no tunnel");
        m.open_transports = 1;
        assert!(m.can_revoke(), "window closed, one tunnel");

        // Replaced: its secret is dead, its tunnel is not.
        m.revoked_at = Some(now);
        m.revoke_reason = Some(REVOKE_REASON_SUPERSEDED.into());
        assert!(m.can_revoke(), "replaced, one tunnel");
        m.open_transports = 0;
        assert!(!m.can_revoke(), "replaced, no tunnel");

        // Revoked for good: nothing left to revoke, even if a count
        // lags behind.
        m.revoke_reason = Some(REVOKE_REASON_SUPERVISOR.into());
        m.open_transports = 1;
        assert!(!m.can_revoke());
        assert!(m.is_ended());
    }

    #[test]
    fn approvals_are_filed_under_the_engine() {
        assert_eq!(session_type_of(Engine::Mysql), SessionType::Mysql);
        assert_eq!(session_type_of(Engine::Postgres), SessionType::Postgres);
    }

    #[test]
    fn labels_name_the_engine() {
        let mut m = row();
        assert_eq!(m.engine_label(), "PostgreSQL");
        m.protocol = "mysql".into();
        assert_eq!(m.engine_label(), "MySQL / MariaDB");
    }
}
