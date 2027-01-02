//! SFTP mandates, seen from the web tier.
//!
//! A mandate is the one-time secret a user gives to an SFTP client
//! (sftp, WinSCP, FileZilla) to reach one SSH asset through the SFTP
//! listener of vauban-proxy-ssh.
//!
//! What this module does, and what it leaves to others:
//!
//! - it draws the secret, shows it once, and keeps nothing of it;
//! - it asks vauban-access to create the mandate. vauban-access decides:
//!   it reads the asset again and evaluates the access rule for the
//!   protocol `sftp`. The web tier only passes the identity, the hash
//!   of the secret and the address of the browser;
//! - it tells vauban-proxy-ssh which address may reach the listener;
//! - it keeps the mandate lists current over the notification socket;
//! - it persists the life of each connection the proxy reports.
//!
//! The secret and its hash never enter a log line, an audit event, a
//! broadcast row or a database row written from here.

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::messages::{AuditEventType, SftpCloseCause, SftpIssuedFrom, SftpMandateDenial};
use shared::sftp_mandate::{
    REVOKE_REASON_OWNER, REVOKE_REASON_POLICY, REVOKE_REASON_SUPERVISOR, SSH_USERNAME,
};
use uuid::Uuid;

use crate::AppState;
use crate::ipc::AuditEvent;
use crate::ipc::access::SftpMandateIssue;
use crate::services::broadcast::WsChannel;

type Conn = diesel_async::pooled_connection::deadpool::Object<diesel_async::AsyncPgConnection>;

/// What the user is shown, once, after a mandate was created.
pub struct IssuedMandate {
    /// The secret. Shown once; not stored anywhere by the web tier.
    pub secret: String,
    pub mandate_uuid: String,
    /// End of the opening window.
    pub window_ends_at: DateTime<Utc>,
    /// Host name the SFTP client connects to.
    pub host: String,
    /// Port the SFTP client connects to.
    pub port: u16,
    /// SSH user name the SFTP client gives. A constant.
    pub username: &'static str,
    /// Fingerprint of the listener's host key, to compare with what the
    /// client shows at the first connection.
    pub host_key_fingerprint: Option<String>,
    /// Connections the mandate may hold open at once.
    pub max_connections: u32,
}

/// Why no mandate was created. Each variant has one constant sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueError {
    /// The SFTP listener is off, or its configuration cannot be read.
    Disabled,
    /// The address of the browser could not be determined.
    NoClientAddress,
    /// vauban-access refused, with its code.
    Denied(SftpMandateDenial),
    /// vauban-access or the proxy could not be reached.
    Unavailable,
}

impl IssueError {
    /// The sentence shown to the user. Constant per cause: nothing
    /// received from another tier is interpolated.
    pub fn message(self) -> &'static str {
        match self {
            IssueError::Disabled => "SFTP access is not enabled on this bastion.",
            IssueError::NoClientAddress => {
                "Your network address could not be determined. SFTP access cannot be granted."
            }
            IssueError::Denied(SftpMandateDenial::NotAllowed) => {
                "No access rule grants you SFTP access to this asset."
            }
            IssueError::Denied(SftpMandateDenial::ApprovalRequired) => {
                "SFTP access to this asset requires an approval. Submit a request first."
            }
            IssueError::Denied(SftpMandateDenial::AssetNotSsh) => {
                "SFTP access is available for SSH assets only."
            }
            IssueError::Denied(SftpMandateDenial::NoPinnedHostKey) => {
                "No SSH host key is pinned for this asset. An administrator must fetch and \
                 pin the host key first."
            }
            IssueError::Denied(SftpMandateDenial::BadRequest | SftpMandateDenial::Internal)
            | IssueError::Unavailable => "SFTP access could not be granted. Try again in a moment.",
        }
    }
}

/// Draw a fresh secret: 256 bits from the operating system.
pub fn draw_secret() -> String {
    use rand::RngCore;
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let secret = shared::sftp_mandate::format_secret(&random);
    random.fill(0);
    secret
}

/// Who asks for a mandate, and from where.
pub struct IssueRequest<'a> {
    pub user_uuid: &'a str,
    pub asset_uuid: &'a str,
    /// Address of the browser, as the web tier sees it.
    pub client_ip: std::net::IpAddr,
    pub issued_from: SftpIssuedFrom,
    /// The terminal session the mandate is issued from, if any.
    pub parent_session_id: Option<&'a str>,
}

/// Create a mandate.
///
/// The caller has already checked the CSRF token, the permission
/// `assets:connect_sftp` and a fresh TOTP code. In order: the secret is
/// drawn, vauban-access creates the mandate (or refuses), the proxy is
/// told the address, the event is audited, the lists are refreshed.
pub async fn issue(
    state: &AppState,
    request: IssueRequest<'_>,
) -> Result<IssuedMandate, IssueError> {
    let sftp = &state.config.ssh.sftp;
    if !sftp.enabled {
        return Err(IssueError::Disabled);
    }
    let port = sftp.listen_port().map_err(|_| IssueError::Disabled)?;
    let client_ip = shared::sftp_mandate::canonical_ip(request.client_ip);
    if client_ip.is_unspecified() {
        return Err(IssueError::NoClientAddress);
    }
    let client_ip_text = client_ip.to_string();

    let secret = draw_secret();
    let Some(secret_hash) = shared::sftp_mandate::hash_secret(&secret) else {
        return Err(IssueError::Unavailable);
    };
    let prefix = shared::sftp_mandate::display_prefix(&secret).to_string();

    let issued = state
        .access_client
        .issue_sftp_mandate(SftpMandateIssue {
            user_uuid: request.user_uuid,
            asset_uuid: request.asset_uuid,
            secret_hash: secret_hash.to_bytes(),
            secret_prefix: &prefix,
            client_ip: &client_ip_text,
            issued_from: request.issued_from,
            parent_session_id: request.parent_session_id,
        })
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "sftp mandate: vauban-access unreachable");
            IssueError::Unavailable
        })?
        .map_err(IssueError::Denied)?;

    // The listener answers only to announced addresses. Without the
    // proxy the mandate would be unusable: say so instead of showing a
    // secret that opens nothing.
    let announced = state.ssh_proxy.as_ref().is_some_and(|proxy| {
        proxy
            .announce_sftp_mandate(&issued.mandate_uuid, &client_ip_text, issued.window_ends_at)
            .is_ok()
    });
    if !announced {
        tracing::warn!(
            mandate_uuid = %issued.mandate_uuid,
            "sftp mandate: address not announced to the proxy; revoking"
        );
        let _ = state
            .access_client
            .revoke_sftp_mandate(
                &issued.mandate_uuid,
                request.user_uuid,
                REVOKE_REASON_POLICY,
            )
            .await;
        return Err(IssueError::Unavailable);
    }

    crate::services::emit_audit(
        state,
        AuditEvent::new(
            AuditEventType::SftpMandateIssued,
            serde_json::json!({
                "mandate_uuid": issued.mandate_uuid,
                "asset_uuid": request.asset_uuid,
                "issued_from": request.issued_from.as_str(),
                "parent_session_id": request.parent_session_id,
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
        host: sftp.advertised_host.clone(),
        port,
        username: SSH_USERNAME,
        host_key_fingerprint: host_key_fingerprint(),
        max_connections: sftp.max_connections_per_mandate,
    })
}

/// Fingerprint of the listener's host key, handed over by the
/// supervisor in the environment. Read once.
pub fn host_key_fingerprint() -> Option<String> {
    static FINGERPRINT: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    FINGERPRINT
        .get_or_init(|| {
            std::env::var(shared::sftp_mandate::env::HOST_KEY_FINGERPRINT)
                .ok()
                .filter(|f| is_plausible_fingerprint(f))
        })
        .clone()
}

/// `SHA256:` followed by base64 without padding. Anything else is not
/// shown: the value comes from the environment and lands in a page.
pub fn is_plausible_fingerprint(text: &str) -> bool {
    text.strip_prefix("SHA256:").is_some_and(|b64| {
        (40..=48).contains(&b64.len())
            && b64
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    })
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
/// address and closes the connections opened with it.
///
/// Idempotent: revoking a mandate already revoked changes nothing and
/// returns `false`. The proxy is told in both cases, so a revocation
/// whose first push was lost still closes the connections.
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
/// The proxy is told to close the connections either way: closing too
/// much is the safe side. But the caller must not report a success,
/// since the secret may still open a connection.
pub async fn try_revoke(
    state: &AppState,
    mandate_uuid: &str,
    actor_uuid: &str,
    by: Revoker,
) -> Result<bool, RevokeNotRecorded> {
    let recorded = state
        .access_client
        .revoke_sftp_mandate(mandate_uuid, actor_uuid, by.reason())
        .await;
    if let Some(ref proxy) = state.ssh_proxy {
        super::session_termination::not_told(mandate_uuid, proxy.revoke_sftp_mandate(mandate_uuid));
    }
    let revoked = match recorded {
        Ok(revoked) => revoked,
        Err(e) => {
            tracing::warn!(error = %e, mandate_uuid, "sftp mandate: revoke not recorded");
            return Err(RevokeNotRecorded);
        }
    };
    if revoked {
        // Taken away whatever the audit says: sent again until it is written.
        crate::services::audit::correct_apart(
            state,
            AuditEvent::new(
                AuditEventType::SftpMandateRevoked,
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
/// Live means: not revoked, and either its opening window is open or a
/// connection it opened is still open. A mandate whose window closed
/// can still hold a transfer; it is revoked too, so that the transfer
/// ends as `mandate_revoked` now and not at the next re-check.
///
/// An error says that some may be left: asked again, it takes those only.
pub async fn revoke_for(
    state: &AppState,
    user_id: Option<i32>,
    asset_id: Option<i32>,
    actor_uuid: &str,
) -> Result<usize, String> {
    use crate::schema::sftp_mandates as m;
    if user_id.is_none() && asset_id.is_none() {
        return Ok(0);
    }
    use crate::schema::proxy_sessions as ps;
    let holding_a_connection = ps::table
        .filter(ps::sftp_mandate_id.is_not_null())
        .filter(ps::status.eq_any(["connecting", "active"]))
        .select(ps::sftp_mandate_id.assume_not_null());
    let mut query = m::table
        .filter(m::revoked_at.is_null())
        .filter(
            m::window_ends_at
                .gt(Utc::now())
                .or(m::id.eq_any(holding_a_connection)),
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
        left => Err(format!("{left} SFTP mandates not recorded as revoked")),
    }
}

/// For each SSH asset shown to `user_id`: what its SFTP button offers.
///
/// An asset is offered SFTP when an active access rule, inside its
/// validity dates, names the protocol `sftp` for one of the user's
/// groups and one of the asset's groups (or the virtual "all assets"
/// group). When one of those rules wants an approval and the user holds
/// no live approval **of type `sftp`**, the button files a request.
///
/// Display only. vauban-access evaluates the rule again at issuance.
pub async fn asset_buttons(
    conn: &mut Conn,
    user_id: i32,
    asset_ids: &[i32],
) -> std::collections::HashMap<i32, crate::templates::assets::asset_list::SftpButton> {
    use crate::schema::{access_rules, asset_asset_groups, proxy_sessions, user_groups};
    use crate::templates::assets::asset_list::SftpButton;
    use std::collections::{HashMap, HashSet};

    let mut out = HashMap::new();
    if asset_ids.is_empty() {
        return out;
    }
    let now = Utc::now();
    // (asset group, requires approval) of the user's rules that name sftp.
    let rules: Vec<(i32, bool)> = access_rules::table
        .inner_join(user_groups::table.on(user_groups::group_id.eq(access_rules::user_group_id)))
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
            access_rules::allowed_protocols
                .contains(vec![Some(shared::access_guard::PROTOCOL_SFTP.to_string())]),
        )
        .select((access_rules::asset_group_id, access_rules::require_approval))
        .load(conn)
        .await
        .unwrap_or_default();
    if rules.is_empty() {
        return out;
    }
    let memberships: Vec<(i32, i32)> = asset_asset_groups::table
        .filter(asset_asset_groups::asset_id.eq_any(asset_ids))
        .select((
            asset_asset_groups::asset_id,
            asset_asset_groups::asset_group_id,
        ))
        .load(conn)
        .await
        .unwrap_or_default();
    let approved: HashSet<i32> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::session_type.eq(crate::models::session::SessionType::Sftp))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .filter(proxy_sessions::asset_id.eq_any(asset_ids))
        .select(proxy_sessions::asset_id)
        .load::<i32>(conn)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();

    let virtual_id = crate::services::virtual_group::virtual_asset_group_id();
    for &asset_id in asset_ids {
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
        // Same aggregation as vauban-access: one granting rule that
        // wants an approval is enough to want one.
        let needs_approval = granting.iter().any(|a| *a);
        let button = if needs_approval && !approved.contains(&asset_id) {
            SftpButton::Request
        } else {
            SftpButton::Available
        };
        out.insert(asset_id, button);
    }
    out
}

/// The assets of `asset_ids` an active rule of `user_id` grants
/// `protocol` on. Display only (which button a row shows).
pub async fn assets_granted(
    conn: &mut Conn,
    user_id: i32,
    asset_ids: &[i32],
    protocol: &str,
) -> std::collections::HashSet<i32> {
    use crate::schema::{access_rules, asset_asset_groups, user_groups};
    use std::collections::HashSet;

    if asset_ids.is_empty() {
        return HashSet::new();
    }
    let now = Utc::now();
    let groups: HashSet<i32> = access_rules::table
        .inner_join(user_groups::table.on(user_groups::group_id.eq(access_rules::user_group_id)))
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
        .filter(access_rules::allowed_protocols.contains(vec![Some(protocol.to_string())]))
        .select(access_rules::asset_group_id)
        .load::<i32>(conn)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    if groups.is_empty() {
        return HashSet::new();
    }
    if groups.contains(&crate::services::virtual_group::virtual_asset_group_id()) {
        return asset_ids.iter().copied().collect();
    }
    asset_asset_groups::table
        .filter(asset_asset_groups::asset_id.eq_any(asset_ids))
        .filter(
            asset_asset_groups::asset_group_id.eq_any(groups.iter().copied().collect::<Vec<_>>()),
        )
        .select(asset_asset_groups::asset_id)
        .load::<i32>(conn)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect()
}

/// One mandate, as the lists show it. No secret, no hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MandateRow {
    pub uuid: Uuid,
    pub owner_uuid: Uuid,
    pub owner_username: String,
    pub asset_name: String,
    /// The first characters of the secret, for the user to tell their
    /// mandates apart.
    pub secret_prefix: String,
    pub client_ip: String,
    pub issued_at: DateTime<Utc>,
    pub window_ends_at: DateTime<Utc>,
    pub issued_from: String,
    pub parent_session_id: Option<Uuid>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoke_reason: Option<String>,
    pub last_used_at: Option<DateTime<Utc>>,
    /// Connections open with this mandate now.
    pub open_connections: i64,
}

/// What a mandate can still do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MandateState {
    /// New connections can be opened.
    Open,
    /// The opening window is over; connections already open go on.
    WindowClosed,
    Revoked,
}

impl MandateRow {
    pub fn state_at(&self, now: DateTime<Utc>) -> MandateState {
        if self.revoked_at.is_some() {
            MandateState::Revoked
        } else if now >= self.window_ends_at {
            MandateState::WindowClosed
        } else {
            MandateState::Open
        }
    }

    pub fn state(&self) -> MandateState {
        self.state_at(Utc::now())
    }

    pub fn is_open(&self) -> bool {
        self.state() == MandateState::Open
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// A mandate that can still open a connection, or still holds one,
    /// is worth revoking.
    pub fn can_revoke(&self) -> bool {
        !self.is_revoked() && (self.is_open() || self.open_connections > 0)
    }

    pub fn state_label(&self) -> &'static str {
        match self.state() {
            MandateState::Open => "Open",
            MandateState::WindowClosed => "Window closed",
            MandateState::Revoked => "Revoked",
        }
    }

    pub fn state_class(&self) -> &'static str {
        match self.state() {
            MandateState::Open => {
                "bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300"
            }
            MandateState::WindowClosed => {
                "bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300"
            }
            MandateState::Revoked => "bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-300",
        }
    }

    pub fn issued_from_label(&self) -> &'static str {
        match self.issued_from.as_str() {
            "terminal" => "Terminal",
            "asset_list" => "Asset list",
            _ => "Other",
        }
    }

    pub fn revoke_reason_label(&self) -> &'static str {
        match self.revoke_reason.as_deref() {
            Some("owner") => "by its owner",
            Some("supervisor") => "by a supervisor",
            Some("superseded") => "replaced by a newer one",
            Some("policy") => "access withdrawn",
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
    ipnetwork::IpNetwork,
    DateTime<Utc>,
    DateTime<Utc>,
    String,
    Option<Uuid>,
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

/// Load the mandates the SFTP access page shows: those that can still
/// do something. A mandate is usable while it is not revoked and
/// either its opening window is open or a connection it opened is still
/// open. The rest is history: it stays in the database and is not
/// listed, so the page does not fill up with rows nobody can act on.
pub async fn list_usable(conn: &mut Conn, scope: Scope) -> Vec<MandateRow> {
    load_mandates(conn, scope, true).await
}

async fn load_mandates(conn: &mut Conn, scope: Scope, usable_only: bool) -> Vec<MandateRow> {
    use crate::schema::{assets, proxy_sessions, sftp_mandates as m, users};

    let mut query = m::table
        .inner_join(users::table.on(users::id.eq(m::user_id)))
        .inner_join(assets::table.on(assets::id.eq(m::asset_id)))
        .select((
            m::id,
            m::uuid,
            users::uuid,
            users::username,
            assets::name,
            m::secret_prefix,
            m::allowed_ip,
            m::issued_at,
            m::window_ends_at,
            m::issued_from,
            m::parent_session_id,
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
        let holding_a_connection = proxy_sessions::table
            .filter(proxy_sessions::sftp_mandate_id.is_not_null())
            .filter(proxy_sessions::status.eq_any(["connecting", "active"]))
            .select(proxy_sessions::sftp_mandate_id.assume_not_null());
        query = query.filter(m::revoked_at.is_null()).filter(
            m::window_ends_at
                .gt(Utc::now())
                .or(m::id.eq_any(holding_a_connection)),
        );
    }
    let rows: Vec<MandateTuple> = match query.load(conn).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "sftp mandates: list query failed");
            return Vec::new();
        }
    };
    if rows.is_empty() {
        return Vec::new();
    }

    let ids: Vec<i32> = rows.iter().map(|r| r.0).collect();
    let open: Vec<(Option<i32>, i64)> = proxy_sessions::table
        .filter(proxy_sessions::sftp_mandate_id.eq_any(&ids))
        .filter(proxy_sessions::status.eq_any(["connecting", "active"]))
        .group_by(proxy_sessions::sftp_mandate_id)
        .select((proxy_sessions::sftp_mandate_id, diesel::dsl::count_star()))
        .load(conn)
        .await
        .unwrap_or_default();

    rows.into_iter()
        .map(|r| MandateRow {
            open_connections: open
                .iter()
                .find(|(id, _)| *id == Some(r.0))
                .map_or(0, |(_, n)| *n),
            uuid: r.1,
            owner_uuid: r.2,
            owner_username: r.3,
            asset_name: r.4,
            secret_prefix: r.5,
            client_ip: r.6.ip().to_string(),
            issued_at: r.7,
            window_ends_at: r.8,
            issued_from: r.9,
            parent_session_id: r.10,
            revoked_at: r.11,
            revoke_reason: r.12,
            last_used_at: r.13,
        })
        .collect()
}

/// The owner of a mandate, if it exists.
pub async fn owner_of(conn: &mut Conn, mandate_uuid: Uuid) -> Option<Uuid> {
    use crate::schema::{sftp_mandates as m, users};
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
/// What goes over the socket is a reload signal, not a row. It names no
/// mandate and carries no data, so it cannot leak a secret, a hash, or
/// another user's mandate; each viewer then fetches its rows, rendered
/// with its own time zone and under its own permissions.
pub async fn broadcast_mandate(state: &AppState, mandate_uuid: &str) {
    use crate::templates::accounts::sftp_mandates::refresh_signal;
    let Ok(uuid) = Uuid::parse_str(mandate_uuid) else {
        return;
    };
    let owner = match state.db_pool.get().await {
        Ok(mut conn) => owner_of(&mut conn, uuid).await,
        Err(_) => None,
    };
    if let Some(owner) = owner {
        let channel = WsChannel::UserSftpMandates(owner.to_string());
        let _ = state
            .broadcast
            .send_raw(&channel.as_str(), refresh_signal(false).to_string())
            .await;
    }
    let _ = state
        .broadcast
        .send_raw(
            &WsChannel::AdminSftpMandates.as_str(),
            refresh_signal(true).to_string(),
        )
        .await;
}

/// Signal the lists for the mandates whose opening window ended since
/// `since`, so they show "Window closed" without a reload.
pub async fn broadcast_closed_windows(state: &AppState, since: DateTime<Utc>, now: DateTime<Utc>) {
    use crate::schema::sftp_mandates as m;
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

// ---------------------------------------------------------------------
// Life of a connection, as vauban-proxy-ssh reports it
// ---------------------------------------------------------------------

/// The session row and the mandate behind a session identifier the
/// proxy named. `None` when the identifier is not an SFTP session:
/// what the proxy says is checked against the database, not trusted.
async fn sftp_session(conn: &mut Conn, session_id: &str) -> Option<(i32, Option<Uuid>)> {
    use crate::schema::{proxy_sessions as ps, sftp_mandates as m};
    let uuid = Uuid::parse_str(session_id).ok()?;
    ps::table
        .left_join(m::table.on(m::id.nullable().eq(ps::sftp_mandate_id)))
        .filter(ps::uuid.eq(uuid))
        .filter(ps::session_type.eq(crate::models::session::SessionType::Sftp))
        .select((ps::id, m::uuid.nullable()))
        .first::<(i32, Option<Uuid>)>(conn)
        .await
        .ok()
}

/// The proxy accepted a client: the row vauban-access inserted as
/// `connecting` becomes `active`.
pub async fn on_opened(state: &AppState, session_id: &str) {
    use crate::schema::proxy_sessions as ps;
    let Ok(mut conn) = state.db_pool.get().await else {
        return;
    };
    let Some((row_id, mandate)) = sftp_session(&mut conn, session_id).await else {
        tracing::warn!(session_id, "sftp: opened session unknown to the database");
        return;
    };
    let updated = diesel::update(
        ps::table
            .filter(ps::id.eq(row_id))
            .filter(ps::status.eq("connecting")),
    )
    .set((
        ps::status.eq("active"),
        ps::connected_at.eq(Some(Utc::now())),
        ps::proxy_instance.eq(Some("vauban-proxy-ssh")),
    ))
    .execute(&mut conn)
    .await
    .unwrap_or(0);
    drop(conn);
    if updated > 0 {
        crate::services::session_termination::broadcast_session_list_updates(state).await;
        if let Some(mandate) = mandate {
            broadcast_mandate(state, &mandate.to_string()).await;
        }
    }
}

/// What the proxy reports when a connection ends.
#[derive(Debug, Clone)]
pub struct ClosedReport<'a> {
    pub session_id: &'a str,
    pub cause: SftpCloseCause,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub requests: u64,
    /// Relative directory of the journal, as the proxy names it.
    pub recording_dir: &'a str,
}

/// Status of a session row closed for `cause`.
pub fn closed_status(cause: SftpCloseCause, was_active: bool) -> &'static str {
    if !was_active {
        // Resolved by vauban-access, never accepted by the proxy.
        return "failed";
    }
    match cause {
        SftpCloseCause::ClientClosed | SftpCloseCause::TargetClosed => "disconnected",
        SftpCloseCause::Deadline => "expired",
        SftpCloseCause::AccessRevoked
        | SftpCloseCause::MandateRevoked
        | SftpCloseCause::Terminated
        | SftpCloseCause::JournalLost
        | SftpCloseCause::BoundExceeded
        | SftpCloseCause::ProxyShutdown => "terminated",
        SftpCloseCause::TargetFailed
        | SftpCloseCause::HostKeyMismatch
        | SftpCloseCause::Internal => "failed",
    }
}

/// The sentence stored as `termination_reason` for a cause.
pub fn cause_sentence(cause: SftpCloseCause) -> &'static str {
    match cause {
        SftpCloseCause::ClientClosed => "The SFTP client closed the connection.",
        SftpCloseCause::TargetClosed => "The target closed the connection.",
        SftpCloseCause::Deadline => "The session reached its maximum duration.",
        SftpCloseCause::AccessRevoked => {
            "Session closed because the access rule no longer grants SFTP."
        }
        SftpCloseCause::MandateRevoked => "Session closed because its SFTP mandate was revoked.",
        SftpCloseCause::Terminated => "Session terminated by an administrator or its owner.",
        SftpCloseCause::JournalLost => {
            "Session closed because its journal could no longer be written."
        }
        SftpCloseCause::BoundExceeded => "Session closed because a protocol bound was exceeded.",
        SftpCloseCause::TargetFailed => "The connection to the target could not be established.",
        SftpCloseCause::ProxyShutdown => "Session closed because the SSH proxy stopped.",
        SftpCloseCause::Internal => "Session closed after an internal error.",
        SftpCloseCause::HostKeyMismatch => "The target did not present its accepted host key.",
    }
}

/// `YYYY/MM/<session>`: the only shape a recording directory may have.
/// The directory is named by the proxy; it is used only when it is the
/// directory of that very session.
pub fn is_recording_dir_of(recording_dir: &str, session_id: &str) -> bool {
    let parts: Vec<&str> = recording_dir.split('/').collect();
    let [year, month, session] = parts.as_slice() else {
        return false;
    };
    year.len() == 4
        && month.len() == 2
        && year.bytes().all(|b| b.is_ascii_digit())
        && month.bytes().all(|b| b.is_ascii_digit())
        && *session == session_id
}

/// The proxy reports the end of a connection: status, counters, where
/// the journal is, then the integrity hydration.
pub async fn on_closed(state: &AppState, report: ClosedReport<'_>) {
    use crate::schema::proxy_sessions as ps;
    let Ok(mut conn) = state.db_pool.get().await else {
        return;
    };
    let Some((row_id, mandate)) = sftp_session(&mut conn, report.session_id).await else {
        tracing::warn!(
            session_id = report.session_id,
            "sftp: closed session unknown to the database"
        );
        return;
    };
    let current: Option<String> = ps::table
        .filter(ps::id.eq(row_id))
        .select(ps::status)
        .first::<String>(&mut conn)
        .await
        .ok();
    let was_active = current.as_deref() == Some("active");
    let still_open = matches!(current.as_deref(), Some("active" | "connecting"));
    let now = Utc::now();
    let recorded = state.config.recording.ssh_recording_enabled()
        && is_recording_dir_of(report.recording_dir, report.session_id);
    let recording_path = recorded.then(|| {
        format!(
            "{}/{}/",
            state.config.recording.storage_path.trim_end_matches('/'),
            report.recording_dir
        )
    });
    let bytes_read = i64::try_from(report.bytes_read).unwrap_or(i64::MAX);
    let bytes_written = i64::try_from(report.bytes_written).unwrap_or(i64::MAX);
    let requests = i32::try_from(report.requests).unwrap_or(i32::MAX);

    // The counters and the journal location are written whatever the
    // status: a session terminated from the web tier a moment earlier
    // still gets its volume and its recording.
    let _ = diesel::update(ps::table.filter(ps::id.eq(row_id)))
        .set((
            // Seen from the bastion: received from the client, sent to it.
            ps::bytes_received.eq(bytes_written),
            ps::bytes_sent.eq(bytes_read),
            ps::commands_count.eq(requests),
            ps::is_recorded.eq(recorded),
            ps::recording_path.eq(recording_path),
            ps::recording_format.eq(recorded.then_some(shared::sftp_mandate::RECORDING_FORMAT)),
        ))
        .execute(&mut conn)
        .await;
    if still_open {
        let _ = diesel::update(ps::table.filter(ps::id.eq(row_id)))
            .set((
                ps::status.eq(closed_status(report.cause, was_active)),
                ps::disconnected_at.eq(Some(now)),
                ps::termination_reason.eq(Some(cause_sentence(report.cause))),
            ))
            .execute(&mut conn)
            .await;
    }
    drop(conn);
    if report.cause == SftpCloseCause::HostKeyMismatch {
        crate::services::target_identity::mark_target_of(
            state,
            report.session_id,
            crate::models::asset::TrustAnchorFlag::SshHostKeyMismatch,
        )
        .await;
    }

    if recorded {
        std::mem::drop(crate::services::recording_hydrator::enqueue_hydration(
            state,
            row_id,
            std::time::Duration::from_secs(state.config.recording.hydration_enqueue_delay_secs),
        ));
    }
    crate::services::session_termination::broadcast_session_list_updates(state).await;
    if let Some(mandate) = mandate {
        broadcast_mandate(state, &mandate.to_string()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drawn_secret_has_the_shape_of_a_mandate_secret() {
        let secret = draw_secret();
        assert!(shared::sftp_mandate::is_well_formed_secret(&secret));
        assert_eq!(secret.len(), shared::sftp_mandate::SECRET_LEN);
        assert!(secret.starts_with("vbs_"));
    }

    #[test]
    fn drawn_secrets_differ() {
        let secrets: std::collections::HashSet<String> = (0..64).map(|_| draw_secret()).collect();
        assert_eq!(secrets.len(), 64);
    }

    #[test]
    fn each_denial_has_a_constant_sentence() {
        let all = [
            IssueError::Disabled,
            IssueError::NoClientAddress,
            IssueError::Unavailable,
            IssueError::Denied(SftpMandateDenial::NotAllowed),
            IssueError::Denied(SftpMandateDenial::ApprovalRequired),
            IssueError::Denied(SftpMandateDenial::AssetNotSsh),
            IssueError::Denied(SftpMandateDenial::NoPinnedHostKey),
            IssueError::Denied(SftpMandateDenial::BadRequest),
            IssueError::Denied(SftpMandateDenial::Internal),
        ];
        for error in all {
            let message = error.message();
            assert!(message.len() > 20, "{error:?}");
            assert!(message.ends_with('.'), "{error:?}");
        }
        // An internal failure and a malformed request read the same: the
        // page does not say which tier failed.
        assert_eq!(
            IssueError::Denied(SftpMandateDenial::Internal).message(),
            IssueError::Unavailable.message()
        );
        assert_eq!(
            IssueError::Denied(SftpMandateDenial::BadRequest).message(),
            IssueError::Unavailable.message()
        );
    }

    #[test]
    fn revoker_gives_the_reason_vauban_access_accepts() {
        for by in [Revoker::Owner, Revoker::Supervisor, Revoker::Policy] {
            assert!(shared::sftp_mandate::is_requestable_revoke_reason(
                by.reason()
            ));
        }
        assert_eq!(Revoker::Owner.reason(), "owner");
        assert_eq!(Revoker::Supervisor.reason(), "supervisor");
        assert_eq!(Revoker::Policy.reason(), "policy");
    }

    fn row() -> MandateRow {
        let now = Utc::now();
        MandateRow {
            uuid: Uuid::new_v4(),
            owner_uuid: Uuid::new_v4(),
            owner_username: "alice".into(),
            asset_name: "srv-01".into(),
            secret_prefix: "vbs_0a1b".into(),
            client_ip: "192.0.2.10".into(),
            issued_at: now,
            window_ends_at: now + chrono::Duration::minutes(15),
            issued_from: "asset_list".into(),
            parent_session_id: None,
            revoked_at: None,
            revoke_reason: None,
            last_used_at: None,
            open_connections: 0,
        }
    }

    #[test]
    fn state_follows_the_window_and_the_revocation() {
        let mut r = row();
        let now = Utc::now();
        assert_eq!(r.state_at(now), MandateState::Open);
        assert_eq!(r.state_at(r.window_ends_at), MandateState::WindowClosed);
        assert_eq!(
            r.state_at(r.window_ends_at + chrono::Duration::hours(1)),
            MandateState::WindowClosed
        );
        r.revoked_at = Some(now);
        assert_eq!(r.state_at(now), MandateState::Revoked);
        assert_eq!(r.state_at(r.window_ends_at), MandateState::Revoked);
    }

    #[test]
    fn a_mandate_is_revocable_while_it_can_open_or_holds_a_connection() {
        let mut r = row();
        assert!(r.can_revoke());
        // Window over, nothing open: nothing left to revoke.
        r.window_ends_at = Utc::now() - chrono::Duration::minutes(1);
        assert!(!r.can_revoke());
        // Window over, a transfer still running.
        r.open_connections = 1;
        assert!(r.can_revoke());
        r.revoked_at = Some(Utc::now());
        assert!(!r.can_revoke());
    }

    #[test]
    fn labels_are_closed_sets() {
        let mut r = row();
        assert_eq!(r.issued_from_label(), "Asset list");
        r.issued_from = "terminal".into();
        assert_eq!(r.issued_from_label(), "Terminal");
        r.issued_from = "<script>".into();
        assert_eq!(r.issued_from_label(), "Other");
        for (reason, label) in [
            ("owner", "by its owner"),
            ("supervisor", "by a supervisor"),
            ("superseded", "replaced by a newer one"),
            ("policy", "access withdrawn"),
            ("<b>x</b>", ""),
        ] {
            r.revoke_reason = Some(reason.into());
            assert_eq!(r.revoke_reason_label(), label);
        }
    }

    #[test]
    fn closed_status_for_each_cause() {
        use SftpCloseCause::*;
        for cause in SftpCloseCause::ALL {
            // Never accepted by the proxy: failed, whatever the cause.
            assert_eq!(closed_status(cause, false), "failed");
            let status = closed_status(cause, true);
            assert!(
                ["disconnected", "expired", "terminated", "failed"].contains(&status),
                "{cause:?}"
            );
            assert!(status.len() <= 15);
            assert!(cause_sentence(cause).ends_with('.'));
        }
        assert_eq!(closed_status(ClientClosed, true), "disconnected");
        assert_eq!(closed_status(Deadline, true), "expired");
        assert_eq!(closed_status(MandateRevoked, true), "terminated");
        assert_eq!(closed_status(TargetFailed, true), "failed");
    }

    #[test]
    fn revocation_sentence_matches_the_resend_filter() {
        // `session_termination` resends closes for rows whose reason
        // starts this way.
        assert!(
            cause_sentence(SftpCloseCause::AccessRevoked)
                .starts_with("Session closed because the access rule ")
        );
    }

    #[test]
    fn attack_recording_dir_of_another_session_is_rejected() {
        let sid = "5b0f2a3c-1111-4222-8333-444455556666";
        assert!(is_recording_dir_of(&format!("2026/11/{sid}"), sid));
        for bad in [
            format!("2026/11/{sid}/"),
            format!("/2026/11/{sid}"),
            format!("2026/11/../{sid}"),
            format!("2026/1/{sid}"),
            format!("26/11/{sid}"),
            "2026/11/00000000-0000-4000-8000-000000000000".to_string(),
            format!("../../etc/{sid}"),
            format!("2026/11/x/{sid}"),
            String::new(),
            sid.to_string(),
        ] {
            assert!(!is_recording_dir_of(&bad, sid), "{bad}");
        }
    }

    #[test]
    fn fingerprint_from_the_environment_is_checked_before_it_is_shown() {
        assert!(is_plausible_fingerprint(
            "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"
        ));
        for bad in [
            "",
            "SHA256:",
            "MD5:aa:bb",
            "SHA256:<script>alert(1)</script>aaaaaaaaaaaaaaaaaaaa",
            "SHA256:short",
            "nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8",
        ] {
            assert!(!is_plausible_fingerprint(bad), "{bad}");
        }
    }

    #[test]
    fn nothing_here_logs_or_broadcasts_the_secret() {
        let src = include_str!("sftp_mandate.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap();
        // The secret is named in `issue` only, and never next to a log
        // macro, an audit event or a broadcast.
        for line in prod.lines() {
            let sink = ["tracing::", "emit_audit", "send_raw", "json!("]
                .iter()
                .any(|s| line.contains(s));
            assert!(
                !(sink && (line.contains("secret") && !line.contains("secret_prefix"))),
                "{line}"
            );
            assert!(!(sink && line.contains("secret_hash")), "{line}");
        }
        // The row a list shows has no field for the secret or its hash.
        let def = prod
            .split("pub struct MandateRow {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("MandateRow");
        assert!(!def.contains("secret_hash"));
        assert!(!def.contains("pub secret:"));
    }
}
