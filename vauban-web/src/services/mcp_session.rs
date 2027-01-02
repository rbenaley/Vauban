//! Shared MCP session-open logic.
//!
//! Used by both the human web connect handler
//! ([`crate::handlers::web::mcp::connect_mcp`]) and the agent-facing hop-1
//! API ([`crate::handlers::api::mcp_sessions`]) so the two surfaces mint the
//! bearer, freeze the whitelist, and push the authorization envelope to
//! `vauban-proxy-mcp` through exactly one code path.
//!
//! vauban-access mints the `SessionToken` and computes the effective tool
//! whitelist; a `McpSessionOpen` IPC pushes the frozen envelope to
//! `vauban-proxy-mcp`. Without the `proxy_mcp` IPC client no MCP session
//! opens (fail-closed).

use crate::AppState;
use crate::error::{AppError, AppResult};
use crate::ipc::McpSessionOpenRequest;
use crate::models::asset::{Asset, AssetType};
use crate::models::session::SessionType;
use crate::schema::{access_rules, asset_asset_groups, asset_groups, user_groups};
use crate::services::access_request::{
    APPROVAL_REQUIRED_MESSAGE, APPROVAL_UNREAD, ApprovalGate, approval_gate, find_approved_grant,
};
use crate::services::mcp_discover::{catalog_from_asset, tool_constraints_json_for_asset};
use crate::services::session_limits::LimitDenied;
use base64::Engine;
use chrono::{DateTime, Utc};
use diesel::OptionalExtension;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use std::collections::BTreeSet;
use uuid::Uuid;

/// Virtual "All assets" group (migration 20260424000000).
const VIRTUAL_ALL_ASSETS_UUID: &str = "00000000-0000-0000-0000-000000000a11";

/// Contract §1: `min(demande, règle, appliance_max)` with
/// `appliance_max` from `[mcp].session_ttl_seconds` (default 3600).
pub const DEFAULT_MCP_SESSION_SECS: i64 = 3600;
pub const TOKEN_CAP_SECS: i64 = 28800;
pub const MCP_SESSION_TTL_FLOOR_SECS: i64 = 30;
pub const MAX_BODY_BYTES: u64 = 1_048_576;
pub const ENVELOPE_MAX_CALLS: u32 = 120;
pub const ENVELOPE_WINDOW_SECONDS: u32 = 60;
pub const MCP_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26"];

/// Normative data-plane bearer (04 §5): `vbw_` + base64url(SessionToken wire).
/// `connection_config.transport` is `tunnel` or `direct` (the default).
pub fn mcp_transport(asset: &Asset) -> String {
    match asset
        .connection_config
        .get("transport")
        .and_then(|v| v.as_str())
        .map(str::trim)
    {
        Some("tunnel") => "tunnel".to_string(),
        _ => "direct".to_string(),
    }
}

/// Prefix of a visit ticket.
pub const TICKET_PREFIX: &str = "vbw_";

/// Random bytes in a visit ticket: 256 bits from the system generator.
pub const TICKET_RANDOM_BYTES: usize = 32;

/// Draw the ticket of a visit: `vbw_` and 256 random bits, base64url.
///
/// The ticket is what the agent presents as `Authorization: Bearer` at
/// hop 2. It is opaque and carries nothing: the leaf finds the visit by
/// the BLAKE3 of the ticket, which is sent to it over IPC next to the
/// session token.
///
/// It is NOT derived from the session token. It used to be the token
/// itself, encoded: an internal authorization object then left the
/// bastion in an HTTP header on every tool call, sat in the agent's
/// configuration and logs, and its length followed the token's
/// signature. The token now travels over IPC only.
pub fn draw_ticket() -> String {
    use rand::RngCore;
    let mut raw = [0u8; TICKET_RANDOM_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let ticket = format!(
        "{TICKET_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    raw.fill(0);
    ticket
}

/// Clamp `[mcp].session_ttl_seconds` to `[30s, 8h]`.
pub fn clamp_appliance_max(appliance_max: i64) -> i64 {
    appliance_max.clamp(MCP_SESSION_TTL_FLOOR_SECS, TOKEN_CAP_SECS)
}

/// Clamp a caller-requested TTL using the compiled default appliance max.
/// Prefer [`clamp_ttl_capped`] with the live `[mcp].session_ttl_seconds`.
pub fn clamp_ttl(requested: Option<i64>) -> i64 {
    clamp_ttl_capped(requested, None, None)
}

/// `min(demande, règle, appliance_max)`.
///
/// `appliance_max` defaults to [`DEFAULT_MCP_SESSION_SECS`]. A positive
/// rule cap shorter than 30s is honoured (rule wins).
pub fn clamp_ttl_capped(
    requested: Option<i64>,
    rule_cap_secs: Option<i32>,
    appliance_max: Option<i64>,
) -> i64 {
    let appliance = clamp_appliance_max(appliance_max.unwrap_or(DEFAULT_MCP_SESSION_SECS));
    let mut ttl = requested
        .unwrap_or(appliance)
        .clamp(MCP_SESSION_TTL_FLOOR_SECS, appliance);
    if let Some(cap) = rule_cap_secs.filter(|c| *c > 0) {
        // `ttl` is at least the floor and `cap` at least 1: never below 1.
        ttl = ttl.min(i64::from(cap));
    }
    ttl
}

/// Read the asset catalog whitelist off `assets.connection_config`
/// (contract §7). `None` = catalog unrestricted (proxy treats as all
/// approved); `Some(list)` = max set for this MCP asset.
pub fn resolve_asset_catalog(asset: &Asset) -> Option<Vec<String>> {
    asset
        .connection_config
        .get("allowed_tools")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
}

/// Effective tool whitelist for `user_uuid` on `asset`, computed by
/// vauban-access (the PDP). Empty means no tool is granted.
pub async fn effective_tools_from_access(
    state: &AppState,
    user_uuid: &str,
    asset: &Asset,
) -> AppResult<Vec<String>> {
    state
        .access_client
        .compute_mcp_effective_tools(user_uuid, &asset.uuid.to_string())
        .await
}

/// The approvals the access rules of a user ask for on an asset's tools.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleGates {
    /// Tools whose calls a person approves (`mcp_hitl_tools`).
    pub hitl: BTreeSet<String>,
    /// Tools that need an approved plan (`mcp_require_plan_tools`).
    pub plan: BTreeSet<String>,
}

impl RuleGates {
    /// Add the approvals of `other`: a union never drops one.
    pub fn add(&mut self, other: Self) {
        self.hitl.extend(other.hitl);
        self.plan.extend(other.plan);
    }
}

/// [`RuleGates`] of the MCP rules in force now, on a connection of its own.
pub async fn rule_gates(
    state: &AppState,
    user_id: i32,
    asset: &Asset,
) -> Result<RuleGates, String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    resolve_rule_gates(&mut conn, user_id, asset)
        .await
        .map_err(|e| e.to_string())
}

/// Union of `mcp_hitl_tools` and of `mcp_require_plan_tools` across the
/// applicable MCP access rules (09 §5.1). The rules are the only source;
/// NULL rows contribute nothing.
pub async fn resolve_rule_gates(
    conn: &mut crate::db::DbConnection,
    user_id: i32,
    asset: &Asset,
) -> AppResult<RuleGates> {
    let group_ids: Vec<i32> = user_groups::table
        .filter(user_groups::user_id.eq(user_id))
        .select(user_groups::group_id)
        .load::<i32>(conn)
        .await?;
    if group_ids.is_empty() {
        return Ok(RuleGates::default());
    }

    let virtual_uuid = Uuid::parse_str(VIRTUAL_ALL_ASSETS_UUID)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("virtual all-assets uuid: {e}")))?;
    let virtual_all_id: Option<i32> = asset_groups::table
        .filter(asset_groups::uuid.eq(virtual_uuid))
        .select(asset_groups::id)
        .first::<i32>(conn)
        .await
        .optional()?;
    let mut asset_group_ids: Vec<i32> = asset_asset_groups::table
        .filter(asset_asset_groups::asset_id.eq(asset.id))
        .select(asset_asset_groups::asset_group_id)
        .load::<i32>(conn)
        .await?;
    asset_group_ids.extend(virtual_all_id);
    if asset_group_ids.is_empty() {
        return Ok(RuleGates::default());
    }

    let now = Utc::now();
    type Tools = Option<Vec<Option<String>>>;
    let rows: Vec<(Tools, Tools)> = access_rules::table
        .filter(access_rules::user_group_id.eq_any(&group_ids))
        .filter(access_rules::asset_group_id.eq_any(&asset_group_ids))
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
        .filter(access_rules::allowed_protocols.contains(vec![Some("mcp".to_string())]))
        .select((
            access_rules::mcp_hitl_tools,
            access_rules::mcp_require_plan_tools,
        ))
        .load(conn)
        .await?;

    let names = |tools: Tools| {
        tools
            .into_iter()
            .flatten()
            .flatten()
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
    };
    let mut gates = RuleGates::default();
    for (hitl, plan) in rows {
        gates.hitl.extend(names(hitl));
        gates.plan.extend(names(plan));
    }
    Ok(gates)
}

/// SPKI pin of the MCP upstream (`connection_config.mcp_upstream_tls_spki`,
/// legacy `tls_spki_pin`). Required: the upstream is always HTTPS (ADR 010).
pub fn mcp_upstream_tls_pin(cfg: &serde_json::Value) -> AppResult<String> {
    let pin = cfg
        .get("mcp_upstream_tls_spki")
        .or_else(|| cfg.get("tls_spki_pin"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::Validation(
                "MCP upstream requires HTTPS: set connection_config.mcp_upstream_tls_spki \
                 (SHA256:<base64> of the server SPKI)"
                    .into(),
            )
        })?;
    if !pin.starts_with("SHA256:") {
        return Err(AppError::Validation(
            "MCP TLS pin must be SHA256:<base64> (same format as RDP rdp_server_cert_fingerprint)"
                .into(),
        ));
    }
    Ok(pin.to_string())
}

/// Whether the asset tells its upstream who is behind each visit
/// (`connection_config.forward_identity_headers`; off unless set).
pub fn mcp_forward_identity(cfg: &serde_json::Value) -> bool {
    cfg.get("forward_identity_headers")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// What a live MCP visit froze at open about its upstream: host, port,
/// transport, TLS pin, and whether it is told who calls. The proxy never
/// re-reads the asset, so when any of these changes the open visits are
/// still talking to the old server, the old way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpUpstreamIdentity {
    host: String,
    port: i32,
    transport: String,
    pin: Option<String>,
    forward_identity: bool,
}

impl McpUpstreamIdentity {
    pub fn of(hostname: &str, port: i32, cfg: &serde_json::Value) -> Self {
        let transport = match cfg.get("transport").and_then(|v| v.as_str()).map(str::trim) {
            Some("tunnel") => "tunnel",
            _ => "direct",
        };
        Self {
            host: hostname.trim().to_ascii_lowercase(),
            port,
            transport: transport.to_string(),
            pin: mcp_upstream_tls_pin(cfg).ok(),
            forward_identity: mcp_forward_identity(cfg),
        }
    }
}

/// Key of `proxy_sessions.metadata`: the server a visit was opened for.
pub const META_UPSTREAM: &str = "mcp_upstream";
/// Key of `proxy_sessions.metadata`, on a visit whose approver granted a
/// duration: the longest visit its access rule allowed then, in seconds
/// (0: no limit).
pub use shared::opening_notes::META_RULE_CAP;

/// Key of `proxy_sessions.metadata`: what the access rule asked for, and
/// got, when the visit opened ([`RuleAsks`]).
pub use shared::opening_notes::META_RULE_ASKS;

/// Key of `proxy_sessions.metadata`: the access grant a visit was opened
/// under ([`NotedGrant`]).
pub use shared::opening_notes::META_GRANT;

/// The access grant of a visit, and the duration it gave then: the recheck
/// ends the visit when that grant is revoked, and shortens it when the grant
/// was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NotedGrant {
    pub uuid: Uuid,
    pub secs: Option<i32>,
}

impl NotedGrant {
    #[must_use]
    pub fn of(gate: &ApprovalGate) -> Option<Self> {
        match gate {
            ApprovalGate::Granted(grant) => Some(Self {
                uuid: grant.uuid,
                secs: grant.max_session_duration,
            }),
            ApprovalGate::NotRequired | ApprovalGate::RequestNeeded => None,
        }
    }

    /// As noted on a visit; `None` on one opened without a grant, or before
    /// Vauban noted it.
    #[must_use]
    pub fn at_open(metadata: &serde_json::Value) -> Option<Self> {
        serde_json::from_value(metadata.get(META_GRANT)?.clone()).ok()
    }

    /// Whether the grant gives less now than it did.
    #[must_use]
    pub fn shortened_to(self, now: Option<i32>) -> bool {
        now.is_some_and(|now| self.secs.is_none_or(|then| now < then))
    }
}

/// What an access rule asks for before a visit opens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuleAsks {
    pub mfa: bool,
    pub approval: bool,
}

impl RuleAsks {
    /// As noted on a visit; `None` on one opened before Vauban noted it.
    #[must_use]
    pub fn at_open(metadata: &serde_json::Value) -> Option<Self> {
        serde_json::from_value(metadata.get(META_RULE_ASKS)?.clone()).ok()
    }

    /// Whether a visit with this metadata may owe its opening to an access
    /// grant it does not name: one opened before Vauban noted either.
    #[must_use]
    pub fn maybe_granted(metadata: &serde_json::Value) -> bool {
        Self::at_open(metadata).is_none_or(|asks| asks.approval)
    }

    fn noted(self) -> serde_json::Value {
        serde_json::json!({ "mfa": self.mfa, "approval": self.approval })
    }

    /// What either asks for.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self {
            mfa: self.mfa || other.mfa,
            approval: self.approval || other.approval,
        }
    }
}

impl McpUpstreamIdentity {
    pub fn of_asset(asset: &Asset) -> Self {
        Self::of(&asset.hostname, asset.port, &asset.connection_config)
    }

    /// Short name of this server, for [`META_UPSTREAM`]. The parts are
    /// written with their length, so no two servers share one.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut h = blake3::Hasher::new();
        for part in [
            self.host.as_str(),
            &self.port.to_string(),
            &self.transport,
            self.pin.as_deref().unwrap_or_default(),
            if self.forward_identity { "1" } else { "0" },
        ] {
            h.update(&(part.len() as u64).to_le_bytes());
            h.update(part.as_bytes());
        }
        h.finalize().to_hex().to_string()
    }
}

/// Whether the asset still names the server a visit was opened for. A visit
/// opened before Vauban noted it is taken as such.
#[must_use]
pub fn opened_for_this_server(metadata: &serde_json::Value, asset: &Asset) -> bool {
    metadata
        .get(META_UPSTREAM)
        .and_then(serde_json::Value::as_str)
        .is_none_or(|noted| noted == McpUpstreamIdentity::of_asset(asset).digest())
}

/// `proxy_sessions.metadata` of a visit about to open. `api_key_id` is read
/// back by `mcp_drift` and the recheck; absent for a Connect (no key).
/// `rule_cap`: the rule's own limit, when the approver granted another.
/// `asks`: what the rule asked for, and the caller has. `grant`: the access
/// grant that answered it.
#[must_use]
pub fn visit_metadata(
    asset: &Asset,
    api_key_id: Option<&str>,
    rule_cap: Option<Option<i32>>,
    asks: RuleAsks,
    grant: Option<NotedGrant>,
) -> serde_json::Value {
    let uuid = grant.map(|grant| grant.uuid.to_string());
    let grant = uuid.as_deref().zip(grant.map(|grant| grant.secs));
    let mut meta = shared::opening_notes::opening_notes((asks.mfa, asks.approval), rule_cap, grant);
    meta["mcp_protocol_versions"] = serde_json::json!(MCP_PROTOCOL_VERSIONS);
    meta[META_UPSTREAM] = McpUpstreamIdentity::of_asset(asset).digest().into();
    if let Some(key) = api_key_id {
        meta["api_key_id"] = key.into();
    }
    meta
}

/// The rule limit that shortens a visit now. A zero or negative one is no
/// limit. A visit whose approver granted its duration keeps it as long as
/// the rule is not stricter than it was at the open.
#[must_use]
pub fn cap_on_visit(rule_secs: Option<i32>, metadata: &serde_json::Value) -> Option<i32> {
    let now = rule_secs.filter(|s| *s > 0)?;
    match metadata
        .get(META_RULE_CAP)
        .and_then(serde_json::Value::as_i64)
    {
        Some(0) | None => Some(now),
        Some(then) if i64::from(now) >= then => None,
        Some(_) => Some(now),
    }
}

/// Refusal of an edit that would send the stored upstream secret to
/// another server.
pub const MCP_SECRET_NEEDS_RETYPING: &str = "The address, port or TLS pin of this MCP server changed: type its upstream secret again, or remove it. The stored one is only for the previous server.";

/// Whether an edit would send the stored upstream secret to a server it was
/// not typed for (another host, port or TLS pin). Whoever manages an asset
/// could otherwise read the secret by pointing the asset at a server of
/// their own. `retyped`: the edit brings a new secret.
pub fn mcp_secret_would_follow(
    existing: &Asset,
    new_type: AssetType,
    new_hostname: &str,
    new_port: i32,
    new_cfg: &serde_json::Value,
    retyped: bool,
) -> bool {
    let keeps_one = new_cfg
        .get("password")
        .and_then(|v| v.as_str())
        .is_some_and(|p| !p.trim().is_empty());
    if new_type != AssetType::Mcp || retyped || !keeps_one {
        return false;
    }
    let before = McpUpstreamIdentity::of(
        &existing.hostname,
        existing.port,
        &existing.connection_config,
    );
    let after = McpUpstreamIdentity::of(new_hostname, new_port, new_cfg);
    existing.asset_type != AssetType::Mcp
        || (before.host, before.port, before.pin) != (after.host, after.port, after.pin)
}

/// A server as the audit log writes it.
#[must_use]
pub fn upstream_said(host: &str, port: i32, cfg: &serde_json::Value) -> serde_json::Value {
    let id = McpUpstreamIdentity::of(host, port, cfg);
    serde_json::json!({
        "host": id.host,
        "port": id.port,
        "transport": id.transport,
        "tls_pin": id.pin,
        "forward_identity": id.forward_identity,
    })
}

/// Details of an MCP asset's update that changed its upstream: where its
/// visits went and where they go now.
pub fn mcp_upstream_change_details(
    existing: &Asset,
    new_hostname: &str,
    new_port: i32,
    new_cfg: &serde_json::Value,
) -> String {
    serde_json::json!({
        "asset": existing.uuid,
        "changes": { "mcp_upstream": {
            "before": upstream_said(&existing.hostname, existing.port, &existing.connection_config),
            "after": upstream_said(new_hostname, new_port, new_cfg),
        }},
    })
    .to_string()
}

/// Whether an edit of `existing` moves the upstream its open MCP visits
/// froze at open (host, port, transport, pin, identity forwarding), or
/// stops it being MCP.
pub fn mcp_upstream_moved(
    existing: &Asset,
    new_type: AssetType,
    new_hostname: &str,
    new_port: i32,
    new_cfg: &serde_json::Value,
) -> bool {
    if existing.asset_type != AssetType::Mcp {
        return false;
    }
    new_type != AssetType::Mcp
        || McpUpstreamIdentity::of(
            &existing.hostname,
            existing.port,
            &existing.connection_config,
        ) != McpUpstreamIdentity::of(new_hostname, new_port, new_cfg)
}

/// Pooled connection the open paths hold.
type Conn = diesel_async::pooled_connection::deadpool::Object<diesel_async::AsyncPgConnection>;

/// The approval step of an MCP open ("Require approval" on the rule), the
/// one SSH, RDP and IACS apply: without the caller's own live approved MCP
/// request for this asset, nothing is opened.
pub async fn approval(
    conn: &mut Conn,
    user_id: i32,
    asset_id: i32,
    require_approval: bool,
) -> AppResult<ApprovalGate> {
    let grant = if require_approval {
        find_approved_grant(conn, user_id, asset_id, SessionType::Mcp, Utc::now())
            .await
            .map_err(|e| AppError::Unavailable {
                sentence: APPROVAL_UNREAD,
                cause: format!("approval of an MCP open: {e}"),
            })?
    } else {
        None
    };
    Ok(approval_gate(require_approval, grant))
}

/// What a visit opened under `gate` lasts at most and says: the duration
/// the approver granted, never past the end of the approval, else the
/// rule's, and the justification the approver read, else the one given at
/// the open.
pub fn under_approval(
    gate: ApprovalGate,
    rule_cap_secs: Option<i32>,
    justification: String,
) -> (Option<i32>, String) {
    match gate {
        ApprovalGate::Granted(grant) => (
            grant.session_secs(Utc::now()).or(rule_cap_secs),
            grant.justification.unwrap_or(justification),
        ),
        ApprovalGate::NotRequired | ApprovalGate::RequestNeeded => (rule_cap_secs, justification),
    }
}

/// The rule's own limit, noted on a visit whose approver granted another
/// one ([`META_RULE_CAP`]).
pub fn rule_cap_beside_grant(
    gate: &ApprovalGate,
    rule_cap_secs: Option<i32>,
) -> Option<Option<i32>> {
    match gate {
        ApprovalGate::Granted(grant) => grant.max_session_duration.map(|_| rule_cap_secs),
        ApprovalGate::NotRequired | ApprovalGate::RequestNeeded => None,
    }
}

/// Who approved the visit opened under `gate`. Kept on the visit, so that
/// the approver never reviews a contestation of it.
pub fn granted_by(gate: &ApprovalGate) -> Option<i32> {
    match gate {
        ApprovalGate::Granted(grant) => grant.approved_by_id,
        ApprovalGate::NotRequired | ApprovalGate::RequestNeeded => None,
    }
}

/// The row of a visit about to open, with who granted it. A row whose
/// answer is lost, or whose caller left meanwhile, may be there all the
/// same: it is ended, and not left active for a visit nobody opens.
pub async fn insert_opening_visit(
    state: &AppState,
    conn: &mut diesel_async::AsyncPgConnection,
    visit: &crate::models::session::NewProxySession,
    granted_by: Option<i32>,
) -> AppResult<Result<(), LimitDenied>> {
    let writing = OpenInProgress {
        state: state.clone(),
        session_uuid: visit.uuid,
        answered: false,
        written: false,
    };
    let written = super::session_limits::insert_admitted(state, conn, visit, granted_by).await;
    if !matches!(&written, Err(e) if super::mcp_lost_answer::answer_lost(e)) {
        writing.answered();
    }
    written.map_err(AppError::Database)
}

/// Drop the row of a visit that never opened ([`open_on_proxy`] does it). A row something ended
/// meanwhile stays: it says who cut the visit, and why. `false`: the
/// database refused, and the row is still there.
pub async fn forget_failed_open(state: &AppState, session_uuid: Uuid) -> bool {
    use crate::schema::proxy_sessions;
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(e) => {
            tracing::error!(session_id = %session_uuid, error = %e, "row of a failed MCP open not removed");
            return false;
        }
    };
    let deleted = diesel::delete(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            // Suspended while it opened included: there is no visit to resume.
            .filter(
                proxy_sessions::status.eq_any(crate::models::session::SessionStatus::OPEN_AS_STR),
            ),
    )
    .execute(&mut conn)
    .await;
    if let Err(e) = &deleted {
        tracing::error!(session_id = %session_uuid, error = %e, "row of a failed MCP open not removed");
    }
    deleted.is_ok()
}

/// Answer to a client that asks for a visit after one Vauban cut.
pub const PREVIOUS_VISIT_CUT: &str =
    "Vauban ended the previous visit before its time: start the client again to open another one";

/// Why a visit ends without anything decided against its user: its time was
/// over, or its own client ended it.
const ENDED_IN_TIME: [&str; 3] = [
    "expired",
    "session_expired",
    super::access_decision::REASON_OWNER_ENDED,
];

/// Whether `visit`, of this user, was ended by anything but its time or its
/// own user. A visit that is not theirs, or that is no more, was not.
pub async fn was_cut(
    conn: &mut diesel_async::AsyncPgConnection,
    user_id: i32,
    visit: Uuid,
) -> diesel::QueryResult<bool> {
    use crate::schema::proxy_sessions;
    let row: Option<(String, Option<String>)> = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::session_type.eq("mcp"))
        .select((proxy_sessions::status, proxy_sessions::termination_reason))
        .first(conn)
        .await
        .optional()?;
    Ok(row.is_some_and(|(status, reason)| {
        status != "active" && !reason.is_some_and(|r| ENDED_IN_TIME.contains(&r.as_str()))
    }))
}

/// Answer to a caller whose visit was ended while it was opening.
pub const ENDED_WHILE_OPENING: &str = "The visit was ended while it was opening";

/// `termination_reason` of a visit Vauban could not read back once the
/// proxy had opened it.
pub const REASON_OPEN_NOT_CONFIRMED: &str = "open_not_confirmed";
/// `termination_reason` of a visit that took too long to open.
pub const REASON_OPEN_TIMEOUT: &str = "open_timeout";
/// How long an open lasts at most, all its steps together.
pub const OPEN_LIMIT: std::time::Duration = std::time::Duration::from_secs(25);

/// Why a visit the proxy just opened must be closed again, or `None` when
/// its row is still active. A terminate that reaches the proxy before the
/// open finds no visit there and changes nothing, so the row is read once
/// more before the ticket is given. A row that cannot be read closes the
/// visit too. `Ok`: the end its row gives; one brought forward before the
/// proxy knew the visit was lost on it.
async fn still_open(state: &AppState, session_uuid: Uuid) -> Result<Option<DateTime<Utc>>, String> {
    use crate::schema::proxy_sessions;
    type Row = (String, Option<String>, Option<DateTime<Utc>>);
    let read = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select((
                proxy_sessions::status,
                proxy_sessions::termination_reason,
                proxy_sessions::expires_at,
            ))
            .first::<Row>(&mut conn)
            .await
            .optional()
            .map_err(|e| e.to_string())
    };
    match read.await {
        Ok(Some((status, _, end))) if status == "active" => Ok(end),
        // The proxy may not have had the visit yet when it was told to
        // suspend it: it would run although its row says it does not.
        Ok(Some((status, _, _)))
            if status == crate::models::session::SessionStatus::Suspended.as_str() =>
        {
            Err(REASON_OPEN_NOT_CONFIRMED.into())
        }
        Ok(Some((_, reason, _))) => Err(reason.unwrap_or_else(|| "user_terminated".into())),
        Ok(None) | Err(_) => Err(REASON_OPEN_NOT_CONFIRMED.into()),
    }
}

/// [`still_open`], once the proxy has the rights of the visit as they are
/// now: a tool taken away while it was opening told a proxy that did not know
/// it. A visit with no right left is ended, and nobody has its ticket.
async fn confirmed(
    state: &AppState,
    session_uuid: Uuid,
    opened: &[String],
) -> Result<(Option<DateTime<Utc>>, Vec<String>), String> {
    let tools = match super::mcp_recheck::refresh_opened(state, session_uuid, opened).await {
        Ok(tools) => tools,
        Err(reason) => {
            if reason != REASON_OPEN_NOT_CONFIRMED {
                end_unopened(state, session_uuid, reason).await;
            }
            return Err(reason.into());
        }
    };
    Ok((still_open(state, session_uuid).await?, tools))
}

/// `termination_reason` of a visit whose opener left before its ticket
/// was given: nobody holds the ticket.
pub const REASON_OPEN_ABANDONED: &str = "open_abandoned";

/// An open in progress. Dropped before [`Self::answered`] (the caller
/// disconnected, and its request with it), it ends the visit: its row
/// must not stay active for a ticket nobody received.
struct OpenInProgress {
    state: AppState,
    session_uuid: Uuid,
    answered: bool,
    /// The row is there: written and confirmed.
    written: bool,
}

impl OpenInProgress {
    fn answered(mut self) {
        self.answered = true;
    }
}

impl Drop for OpenInProgress {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        let (state, session_uuid) = (self.state.clone(), self.session_uuid);
        let written = self.written;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let mut waits = super::mcp_lost_answer::LOOK_WAITS.iter();
                while !end_unopened(&state, session_uuid, REASON_OPEN_ABANDONED).await && !written {
                    // PostgreSQL may still be writing the row.
                    let Some(wait) = waits.next() else { break };
                    tokio::time::sleep(crate::waits::wait(*wait)).await;
                }
            });
        }
    }
}

/// End a visit nobody received the ticket of, for `reason`: the proxy is
/// told at once (it may open it late, or have opened it), and the row is
/// ended, tried again while the database is away. A row something else
/// ended meanwhile keeps its own reason.
async fn end_unopened(state: &AppState, session_uuid: Uuid, reason: &'static str) -> bool {
    use crate::schema::proxy_sessions;
    if let Some(proxy) = state.proxy_mcp.as_ref()
        && let Err(e) = proxy.terminate_session(&session_uuid.to_string(), reason)
    {
        tracing::error!(session_id = %session_uuid, reason, error = %e, "MCP visit not opened: terminate not sent, the recheck resends it");
    }
    let ended = super::mcp_persist::until_done(
        "end of a visit that did not open",
        &super::mcp_persist::RETRY_WAITS,
        || async {
            let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
            diesel::update(
                proxy_sessions::table
                    .filter(proxy_sessions::uuid.eq(session_uuid))
                    .filter(
                        proxy_sessions::status
                            .eq_any(crate::models::session::SessionStatus::OPEN_AS_STR),
                    ),
            )
            .set((
                proxy_sessions::status.eq("terminated"),
                proxy_sessions::disconnected_at.eq(Utc::now()),
                proxy_sessions::termination_reason.eq(reason),
            ))
            .returning(proxy_sessions::id)
            .get_results::<i32>(&mut conn)
            .await
            .map_err(|e| e.to_string())
        },
    )
    .await;
    let ended = ended.unwrap_or_default();
    for id in &ended {
        tracing::info!(session_id = %session_uuid, reason, "MCP visit ended before its ticket was given");
        super::mcp_control::show_recording_of_ended_visit(state, *id);
    }
    !ended.is_empty()
}

/// A visit the proxy opened: its ticket, its end as the access rules set it
/// at the open (never later than the caller asked), and the tools the proxy
/// was given last.
#[derive(Debug)]
pub struct OpenedVisit {
    pub bearer: String,
    pub expires_at: DateTime<Utc>,
    pub tools: Vec<String>,
}

/// The rule asks for a second factor the caller did not give.
pub const MFA_REQUIRED: &str = "MFA verification required for this asset";

/// How long the answer of a failed open waits for the end of its row.
const END_SEEN_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Push a freshly-minted MCP session to `vauban-proxy-mcp`.
///
/// It takes its own database connections, one at a time: the caller holds
/// none meanwhile, or as many opens at once as the pool has connections
/// would wait for each other and freeze all of vauban-web.
///
/// An open lasts [`OPEN_LIMIT`] at most: past it the visit is ended
/// ([`REASON_OPEN_TIMEOUT`]) and the caller reads a sentence.
///
/// Order (04 §4): IssueSessionToken → supervisor TcpConnect (FD to proxy)
/// → McpSessionOpen (proxy verifies token + claims FD + AccessGuard).
#[allow(clippy::too_many_arguments)]
pub async fn open_on_proxy(
    state: &AppState,
    user_uuid: &str,
    api_key_id: Option<&str>,
    asset: &Asset,
    session_uuid: Uuid,
    expires_at: DateTime<Utc>,
    justification: &str,
    connected_at: DateTime<Utc>,
    mfa_verified: bool,
) -> AppResult<OpenedVisit> {
    if let Some(ref proxy) = state.proxy_mcp {
        let opening = OpenInProgress {
            state: state.clone(),
            session_uuid,
            answered: false,
            written: true,
        };
        let answer = tokio::time::timeout(
            OPEN_LIMIT,
            open_via_ipc(
                state,
                proxy,
                user_uuid,
                api_key_id,
                asset,
                session_uuid,
                expires_at,
                justification,
                connected_at,
                mfa_verified,
            ),
        )
        .await;
        // The proxy holds the visit, or may still open it: the visit is
        // ended for this reason, its row and its recording stay.
        let (reason, error) = match answer {
            Ok(Ok(Some(opened))) => {
                opening.answered();
                return Ok(opened);
            }
            // The proxy holds no visit: the row goes, unless something
            // ended it. When the caller leaves first, or the database
            // refuses, `opening` ends the row.
            Ok(Err(e)) => {
                if forget_failed_open(state, session_uuid).await {
                    opening.answered();
                }
                return Err(e);
            }
            Ok(Ok(None)) => (
                REASON_OPEN_NOT_CONFIRMED,
                AppError::Conflict(ENDED_WHILE_OPENING.into()),
            ),
            Err(_) => (
                REASON_OPEN_TIMEOUT,
                AppError::Unavailable {
                    sentence: shared::mcp_policy::OPEN_TOO_SLOW,
                    cause: format!("MCP open {session_uuid} not finished after {OPEN_LIMIT:?}"),
                },
            ),
        };
        opening.answered();
        let state = state.clone();
        let end = tokio::spawn(async move { end_unopened(&state, session_uuid, reason).await });
        // Seen ended by whoever reads the answer, unless the database is
        // away: the end then goes on by itself.
        let _ = tokio::time::timeout(END_SEEN_WITHIN, end).await;
        Err(error)
    } else {
        forget_failed_open(state, session_uuid).await;
        Err(AppError::Internal(anyhow::anyhow!(
            "MCP open requires proxy_mcp IPC (session token on a brokered FD)"
        )))
    }
}

/// `Ok(None)`: the proxy opened the visit but its row could not be read back.
#[allow(clippy::too_many_arguments)]
async fn open_via_ipc(
    state: &AppState,
    proxy: &crate::ipc::ProxyMcpClient,
    user_uuid: &str,
    api_key_id: Option<&str>,
    asset: &Asset,
    session_uuid: Uuid,
    expires_at: DateTime<Utc>,
    justification: &str,
    connected_at: DateTime<Utc>,
    mfa_verified: bool,
) -> AppResult<Option<OpenedVisit>> {
    // The visit's row is written: an edit of the asset from now on ends it.
    // One that landed before is seen here, so no visit opens for a server
    // the asset no longer names.
    let (current, user_id, user_name) = {
        let mut conn = state
            .db_pool
            .get()
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("DB pool: {e}")))?;
        let current: Option<Asset> = crate::schema::assets::table
            .filter(crate::schema::assets::id.eq(asset.id))
            .filter(crate::schema::assets::is_deleted.eq(false))
            .first(&mut conn)
            .await
            .optional()?;
        let (user_id, user_name): (i32, String) = crate::schema::users::table
            .filter(
                crate::schema::users::uuid.eq(Uuid::parse_str(user_uuid)
                    .map_err(|e| AppError::Validation(format!("invalid user uuid: {e}")))?),
            )
            .select((crate::schema::users::id, crate::schema::users::username))
            .first(&mut conn)
            .await?;
        (current, user_id, user_name)
    };
    let Some(current) = current.filter(|a| {
        a.asset_type == AssetType::Mcp
            && McpUpstreamIdentity::of_asset(a) == McpUpstreamIdentity::of_asset(asset)
    }) else {
        return Err(AppError::Conflict(ASSET_CHANGED_WHILE_OPENING.into()));
    };
    let asset = &current;
    // The same for the API key: revoked from now on, it finds the row and
    // ends the visit; revoked before, it is seen here.
    let opened_with = serde_json::json!({ "api_key_id": api_key_id });
    if let Some(why) = crate::services::mcp_recheck::opener_key_state(state, &opened_with)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("API key: {e}")))?
    {
        return Err(AppError::Authorization(why.into()));
    }
    // Read before the grant and again after it: a rule that ends in between
    // keeps the approvals it asked for on the tools it still grants here.
    let mut gates = rule_gates(state, user_id, asset)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("approval rules: {e}")))?;

    let token_params = shared::session_token::SessionTokenParams {
        session_id: session_uuid.to_string(),
        user_uuid: user_uuid.to_string(),
        asset_uuid: asset.uuid.to_string(),
        protocol: shared::access_guard::PROTOCOL_MCP.to_string(),
        host: asset.hostname.clone(),
        port: asset.port as u16,
        target_service: shared::messages::Service::ProxyMcp,
    };

    let issued = state
        .access_client
        .issue_session_token(token_params)
        .await
        .map_err(|e| AppError::Authorization(format!("session token mint failed: {e}")))?;

    // The flags of the token itself: whichever path asked for this open,
    // and even if the rule changed since it looked, no visit opens without
    // the second factor or the approval its rule requires.
    if issued.require_mfa && !mfa_verified {
        return Err(AppError::Authorization(MFA_REQUIRED.into()));
    }
    let mut granted_secs = None;
    if issued.require_approval {
        let mut conn = state
            .db_pool
            .get()
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("DB pool: {e}")))?;
        let ApprovalGate::Granted(grant) = approval(&mut conn, user_id, asset.id, true).await?
        else {
            return Err(AppError::Authorization(APPROVAL_REQUIRED_MESSAGE.into()));
        };
        granted_secs = grant.session_secs(connected_at);
    }

    // Access is the source of truth for the tool whitelist.
    let allowed_tools = match issued.effective_tools {
        Some(tools) if !tools.is_empty() => Some(tools),
        Some(_) => {
            return Err(AppError::Authorization(
                "No MCP tools granted by access rules (empty whitelist)".to_string(),
            ));
        }
        None => {
            return Err(AppError::Authorization(
                "Access did not return MCP effective_tools".to_string(),
            ));
        }
    };
    // The rule and the grant may have been shortened since the caller read
    // them.
    let expires_at = shorten_to_rule(
        state,
        session_uuid,
        (issued.max_session_duration, granted_secs),
        RuleAsks {
            mfa: issued.require_mfa,
            approval: issued.require_approval,
        },
        connected_at,
        expires_at,
    )
    .await?;
    let session_token = issued.token;
    // The ticket is drawn, not derived: nothing of the session token
    // reaches the agent.
    let bearer = draw_ticket();
    let vbw_hash: [u8; 32] = *blake3::hash(bearer.as_bytes()).as_bytes();

    // ADR 010: refuse before brokering an FD that could only carry plaintext.
    let upstream_tls_spki_pin = Some(mcp_upstream_tls_pin(&asset.connection_config)?);
    // A forwarding asset signs who calls: a key missing since before keys
    // existed is sealed now; refuse before any FD if it still is not.
    let config = crate::services::mcp_identity_key::seal_missing_identity_key(
        state,
        asset.id,
        &asset.uuid,
        &asset.connection_config,
    )
    .await?;
    let identity_signing_key = crate::services::mcp_identity_key::identity_key_blob(&config)?;
    let identity_public_key =
        crate::services::mcp_identity_key::identity_public_key(&config).unwrap_or_default();

    // The supervisor brokers the upstream TCP FD to the proxy before
    // McpSessionOpen (same order as SSH/RDP).
    if let Some(ref supervisor) = state.supervisor {
        match supervisor
            .request_tcp_connect(
                &session_uuid.to_string(),
                &asset.hostname,
                asset.port as u16,
                shared::messages::Service::ProxyMcp,
                session_token.clone(),
            )
            .await
        {
            Ok(result) if result.success => {
                tracing::debug!(
                    session_id = %session_uuid,
                    host = %asset.hostname,
                    port = asset.port,
                    "MCP upstream TcpConnect brokered by supervisor"
                );
            }
            Ok(result) => {
                let msg = result
                    .error
                    .unwrap_or_else(|| "Failed to establish MCP upstream TCP".to_string());
                return Err(server_unreachable(msg));
            }
            Err(e) => {
                return Err(server_unreachable(format!(
                    "MCP TcpConnect request failed: {e}"
                )));
            }
        }
    } else {
        tracing::warn!(
            session_id = %session_uuid,
            "No supervisor client — MCP open without FD broker (lab only)"
        );
    }

    // Règle d'or (Phase 1): ship vault ciphertext only — proxy VaultDecrypts.
    // Empty password = no upstream Bearer (local-tools / auth none).
    let credential_blob = credential_ciphertext_blob(asset)?;

    let forward_identity_headers = mcp_forward_identity(&asset.connection_config);

    if asset
        .hostname
        .trim()
        .to_ascii_lowercase()
        .starts_with("https://")
        || asset
            .hostname
            .trim()
            .to_ascii_lowercase()
            .starts_with("http://")
    {
        return Err(AppError::Validation(
            "MCP asset hostname must be bare (no URL scheme); the upstream is always HTTPS".into(),
        ));
    }

    let tool_constraints_json = {
        gates.add(
            rule_gates(state, user_id, asset)
                .await
                .map_err(|e| AppError::Internal(anyhow::anyhow!("approval rules: {e}")))?,
        );
        if state.config.mcp.require_seal {
            for tool in catalog_from_asset(asset) {
                if tool.is_approved() {
                    gates.plan.insert(tool.name);
                }
            }
        }
        // The granted tools' approved cards travel with the open: the
        // proxy serves them as tools/list.
        let granted: BTreeSet<String> = allowed_tools.iter().flatten().cloned().collect();
        tool_constraints_json_for_asset(
            &asset.connection_config,
            &gates.hitl,
            &gates.plan,
            Some(&granted),
        )
    };

    let envelope_on_exceed = asset
        .connection_config
        .get("envelope_on_exceed")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| matches!(*s, "throttle" | "alert" | "suspend"))
        .unwrap_or("throttle")
        .to_string();

    let open_req = McpSessionOpenRequest {
        session_id: session_uuid.to_string(),
        asset_id: asset.uuid.to_string(),
        user_id: user_uuid.to_string(),
        api_key_id: api_key_id.unwrap_or("").to_string(),
        expires_at: expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        vbw_hash,
        allowed_tools,
        tool_constraints_json,
        envelope_max_calls: ENVELOPE_MAX_CALLS,
        envelope_window_seconds: ENVELOPE_WINDOW_SECONDS,
        envelope_on_exceed,
        upstream_host: asset.hostname.clone(),
        upstream_port: asset.port as u16,
        upstream_tls_spki_pin,
        forward_identity_headers,
        credential_blob,
        justification: justification.to_string(),
        max_body_bytes: MAX_BODY_BYTES,
        session_token,
        recording_open_unix: connected_at.timestamp().max(0) as u64,
        transport: mcp_transport(asset),
        require_seal: state.config.mcp.require_seal,
        user_name,
        identity_signing_key,
        identity_public_key,
    };

    let sent = open_req.allowed_tools.clone().unwrap_or_default();
    match proxy.open_session(open_req).await {
        Ok(opened) if opened.success => match confirmed(state, session_uuid, &sent).await {
            Ok((end, tools)) => {
                let sooner = end.filter(|end| *end < expires_at);
                if let Some(end) = sooner {
                    crate::services::mcp_recheck::push_end(state, session_uuid, end);
                }
                let expires_at = sooner.unwrap_or(expires_at);
                Ok(Some(OpenedVisit {
                    bearer,
                    expires_at,
                    tools,
                }))
            }
            Err(reason) if reason == REASON_OPEN_NOT_CONFIRMED => {
                tracing::warn!(session_id = %session_uuid, "MCP visit open on the proxy but not confirmed by the database: closed");
                Ok(None)
            }
            Err(reason) => {
                tracing::warn!(session_id = %session_uuid, reason = %reason, "MCP visit ended while it was opening");
                if let Err(e) = proxy.terminate_session(&session_uuid.to_string(), &reason) {
                    tracing::error!(session_id = %session_uuid, error = %e, "MCP visit ended while opening: terminate not sent, the recheck resends it");
                }
                Err(AppError::Conflict(ENDED_WHILE_OPENING.into()))
            }
        },
        Ok(opened) if opened.error.as_deref() == Some(shared::mcp_policy::OPEN_TERMINATED) => {
            tracing::warn!(session_id = %session_uuid, "MCP visit ended while it was opening, refused by the proxy");
            Err(AppError::Conflict(ENDED_WHILE_OPENING.into()))
        }
        Ok(opened) => {
            let error = opened.error.unwrap_or_else(|| "unknown".to_string());
            let cause = format!("proxy-mcp refused open: {error}");
            match shared::mcp_policy::open_retry_sentence(&error) {
                Some(sentence) => Err(AppError::Unavailable { sentence, cause }),
                None => Err(AppError::Internal(anyhow::anyhow!(cause))),
            }
        }
        Err(e) => Err(e),
    }
}

/// Answer to a caller whose asset was changed or deleted while the visit
/// was opening.
pub const ASSET_CHANGED_WHILE_OPENING: &str =
    "The MCP server's settings changed while the visit was opening. Open it again.";

/// Answer to a caller whose access rule asks for an approval since it looked.
pub const RULE_CHANGED_WHILE_OPENING: &str =
    "The access rule changed while the visit was opening. Open it again.";

/// The end of a visit about to open, brought forward when its rule or its
/// grant (`limits`, in seconds) allows less than the caller read
/// ([`cap_on_visit`]), or its row says so already; the row says the same, and
/// what the rule asks for since, which the caller has.
async fn shorten_to_rule(
    state: &AppState,
    session_uuid: Uuid,
    limits: (Option<i32>, Option<i32>),
    asks: RuleAsks,
    connected_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> AppResult<DateTime<Utc>> {
    use crate::schema::proxy_sessions;
    use diesel::PgJsonbExpressionMethods;
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB pool: {e}")))?;
    let row = || proxy_sessions::table.filter(proxy_sessions::uuid.eq(session_uuid));
    let (mut metadata, written): (serde_json::Value, Option<DateTime<Utc>>) = row()
        .select((proxy_sessions::metadata, proxy_sessions::expires_at))
        .first(&mut conn)
        .await?;
    // A grant shortened since the row was written brought it forward.
    let expires_at = written.map_or(expires_at, |end| end.min(expires_at));
    let before = RuleAsks::at_open(&metadata);
    // The caller noted no grant and nobody who gave it: the visit would
    // outlive the grant, and its approver could judge it.
    if asks.approval && before.is_some_and(|before| !before.approval) {
        return Err(AppError::Conflict(RULE_CHANGED_WHILE_OPENING.into()));
    }
    if let Some(before) = before
        && before.and(asks) != before
    {
        // Added to what the row holds: another write may add to it meanwhile.
        let now_asks = serde_json::json!({ META_RULE_ASKS: before.and(asks).noted() });
        metadata[META_RULE_ASKS] = now_asks[META_RULE_ASKS].clone();
        diesel::update(row())
            .set(proxy_sessions::metadata.eq(proxy_sessions::metadata.concat(now_asks)))
            .execute(&mut conn)
            .await?;
    }
    let limits = [cap_on_visit(limits.0, &metadata), limits.1];
    let Some(secs) = limits.into_iter().flatten().filter(|s| *s > 0).min() else {
        return Ok(expires_at);
    };
    let end = connected_at + chrono::Duration::seconds(i64::from(secs));
    if end >= expires_at {
        return Ok(expires_at);
    }
    // Never later than the row says: a grant shortened meanwhile wrote it.
    diesel::update(row().filter(proxy_sessions::expires_at.gt(end)))
        .set((
            proxy_sessions::expires_at.eq(end),
            proxy_sessions::max_session_duration.eq(secs),
        ))
        .execute(&mut conn)
        .await?;
    Ok(end)
}

/// The connection to the MCP server failed: an agent reads that it may
/// try again, the log and the Connect page the cause.
fn server_unreachable(cause: String) -> AppError {
    AppError::Unavailable {
        sentence: shared::mcp_policy::SERVER_UNREACHABLE,
        cause,
    }
}

/// Vault ciphertext bytes for `McpSessionOpen.credential_blob`.
///
/// Fail-closed: a non-empty `connection_config.password` that is not a
/// vault envelope is refused (web must never ship plaintext on IPC).
fn credential_ciphertext_blob(asset: &Asset) -> AppResult<Vec<u8>> {
    let pw = asset
        .connection_config
        .get("password")
        .and_then(|v| v.as_str());
    credential_ciphertext_from_password(pw)
}

pub(crate) fn credential_ciphertext_from_password(password: Option<&str>) -> AppResult<Vec<u8>> {
    let Some(pw) = password.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    if !shared::vault_envelope::is_vault_envelope(pw) {
        return Err(AppError::Validation(
            "MCP upstream bearer must be vault-encrypted (re-save the asset under supervisor)"
                .into(),
        ));
    }
    Ok(pw.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn granted(duration: Option<i32>, justification: Option<&str>) -> ApprovalGate {
        ApprovalGate::Granted(crate::services::access_request::ApprovedGrant {
            uuid: Uuid::nil(),
            max_session_duration: duration,
            justification: justification.map(str::to_string),
            approved_by_id: Some(7),
            expires_at: None,
        })
    }

    #[test]
    fn the_approver_of_a_visit_is_the_one_of_its_grant() {
        assert_eq!(granted_by(&granted(None, None)), Some(7));
        assert_eq!(granted_by(&ApprovalGate::NotRequired), None);
        assert_eq!(granted_by(&ApprovalGate::RequestNeeded), None);
    }

    #[test]
    fn a_visit_runs_under_what_the_approver_granted() {
        let asked = || "asked".to_string();
        assert_eq!(
            under_approval(granted(Some(600), Some("approved")), Some(3600), asked()),
            (Some(600), "approved".into())
        );
        assert_eq!(
            under_approval(granted(None, None), Some(3600), asked()),
            (Some(3600), "asked".into())
        );
        assert_eq!(
            under_approval(ApprovalGate::NotRequired, Some(3600), asked()),
            (Some(3600), "asked".into())
        );
    }

    /// Both MCP opens decide before they write the row, and drop a failed
    /// row only through the helper that keeps an ended one.
    #[test]
    fn every_mcp_open_asks_for_the_approval_before_it_writes_its_row() {
        for (name, src) in [
            ("connect", include_str!("../handlers/web/mcp.rs")),
            ("hop 1", include_str!("../handlers/api/mcp_sessions.rs")),
        ] {
            let gate = src.find("access_result.require_approval");
            let insert =
                src.find("insert_opening_visit(&state, &mut conn, &new_session, granted_by)");
            assert!(gate.is_some() && insert.is_some(), "{name}");
            assert!(gate < insert, "{name}: the approval comes first");
            // `open_on_proxy` ends the row of an open that fails, for both.
            assert!(!src.contains("forget_failed_open("), "{name}");
            let (insert, open) = (insert.unwrap(), src.find("open_on_proxy(\n").unwrap());
            assert!(
                insert < open && src[insert..open].contains("drop(conn);"),
                "{name}: no connection is held while the proxy opens the visit"
            );
            assert!(!src.contains("diesel::delete("), "{name}");
        }
        let shared = include_str!("mcp_session.rs");
        let shared = shared.split("mod tests {").next().unwrap();
        // No link to the proxy, and an open the proxy does not hold.
        assert_eq!(
            shared
                .matches("forget_failed_open(state, session_uuid).await")
                .count(),
            2
        );
    }

    proptest::proptest! {
        /// The approver's duration always wins, and no duration is made up.
        #[test]
        fn the_granted_duration_wins_over_the_rule(
            granted_secs in proptest::option::of(1i32..100_000),
            rule in proptest::option::of(1i32..100_000),
        ) {
            let (cap, _) = under_approval(granted(granted_secs, None), rule, String::new());
            proptest::prop_assert_eq!(cap, granted_secs.or(rule));
        }
    }

    #[test]
    fn test_tls_pin_is_mandatory() {
        use serde_json::json;
        for cfg in [json!({}), json!({"mcp_upstream_tls_spki": "  "})] {
            let err = mcp_upstream_tls_pin(&cfg).unwrap_err();
            assert!(err.to_string().contains("requires HTTPS"), "{err}");
        }
        let err = mcp_upstream_tls_pin(&json!({"tls_spki_pin": "md5:x"})).unwrap_err();
        assert!(err.to_string().contains("SHA256:<base64>"), "{err}");
        let pin = mcp_upstream_tls_pin(
            &json!({"mcp_upstream_tls_spki": " SHA256:abc= ", "tls_spki_pin": "SHA256:old"}),
        )
        .unwrap();
        assert_eq!(pin, "SHA256:abc=");
        assert_eq!(
            mcp_upstream_tls_pin(&json!({"tls_spki_pin": "SHA256:old"})).unwrap(),
            "SHA256:old"
        );
    }

    #[test]
    fn test_mcp_transport_defaults_to_direct() {
        use serde_json::json;
        let mut asset = Asset {
            id: 1,
            uuid: uuid::Uuid::new_v4(),
            name: "mcp".into(),
            hostname: "mcp.example".into(),
            port: 443,
            asset_type: crate::models::asset::AssetType::Mcp,
            status: "online".into(),
            description: None,
            connection_config: json!({}),
            created_by_id: None,
            updated_by_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            is_deleted: false,
            deleted_at: None,
            connection_username: String::new(),
            db_route_mode: None,
            ssh_gateway_asset_id: None,
            db_tls_server_name: None,
            db_route_revision: None,
            created_by_api_key_uuid: None,
        };
        for (cfg, want) in [
            (json!({}), "direct"),
            (json!({"transport": " tunnel "}), "tunnel"),
            (json!({"transport": "direct"}), "direct"),
            (json!({"transport": "TUNNEL"}), "direct"),
            (json!({"transport": 1}), "direct"),
        ] {
            asset.connection_config = cfg;
            assert_eq!(mcp_transport(&asset), want, "{}", asset.connection_config);
        }
    }

    fn mcp_asset(hostname: &str, port: i32, cfg: serde_json::Value) -> Asset {
        Asset {
            id: 1,
            uuid: uuid::Uuid::new_v4(),
            name: "mcp".into(),
            hostname: hostname.into(),
            port,
            asset_type: AssetType::Mcp,
            status: "online".into(),
            description: None,
            connection_config: cfg,
            created_by_id: None,
            updated_by_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            is_deleted: false,
            deleted_at: None,
            connection_username: String::new(),
            db_route_mode: None,
            ssh_gateway_asset_id: None,
            db_tls_server_name: None,
            db_route_revision: None,
            created_by_api_key_uuid: None,
        }
    }

    #[test]
    fn test_mcp_upstream_moved_only_on_what_a_visit_froze() {
        use serde_json::json;
        let pin = "SHA256:old=";
        let cfg = json!({"mcp_upstream_tls_spki": pin, "transport": "direct", "note": "a"});
        let asset = mcp_asset("MCP.example", 443, cfg.clone());
        let moved = |ty, host: &str, port, c: serde_json::Value| {
            mcp_upstream_moved(&asset, ty, host, port, &c)
        };

        assert!(!moved(AssetType::Mcp, "MCP.example", 443, cfg.clone()));
        assert!(!moved(AssetType::Mcp, " mcp.example ", 443, cfg.clone()));
        assert!(!moved(
            AssetType::Mcp,
            "mcp.example",
            443,
            json!({"tls_spki_pin": pin, "note": "b"})
        ));

        assert!(moved(AssetType::Mcp, "other.example", 443, cfg.clone()));
        assert!(moved(AssetType::Mcp, "mcp.example", 8443, cfg.clone()));
        assert!(moved(
            AssetType::Mcp,
            "mcp.example",
            443,
            json!({"mcp_upstream_tls_spki": "SHA256:new="})
        ));
        assert!(moved(
            AssetType::Mcp,
            "mcp.example",
            443,
            json!({"mcp_upstream_tls_spki": pin, "transport": "tunnel"})
        ));
        assert!(moved(AssetType::Mcp, "mcp.example", 443, json!({})));
        assert!(moved(AssetType::Ssh, "mcp.example", 443, cfg));
    }

    #[test]
    fn test_mcp_upstream_moved_when_identity_forwarding_changes() {
        use serde_json::json;
        let cfg = |forward: serde_json::Value| json!({"mcp_upstream_tls_spki": "SHA256:p=", "forward_identity_headers": forward});
        let off = json!({"mcp_upstream_tls_spki": "SHA256:p="});
        for (stored, edited, want) in [
            (off.clone(), cfg(json!(true)), true),
            (cfg(json!(true)), off.clone(), true),
            (cfg(json!(true)), cfg(json!(false)), true),
            (cfg(json!(true)), cfg(json!(true)), false),
            (off.clone(), cfg(json!(false)), false),
            (off.clone(), cfg(json!("true")), false),
        ] {
            let asset = mcp_asset("mcp.example", 443, stored.clone());
            assert_eq!(
                mcp_upstream_moved(&asset, AssetType::Mcp, "mcp.example", 443, &edited),
                want,
                "{stored} -> {edited}"
            );
        }
    }

    #[test]
    fn test_mcp_upstream_moved_ignores_non_mcp_assets() {
        use serde_json::json;
        let mut asset = mcp_asset("h", 22, json!({}));
        asset.asset_type = AssetType::Ssh;
        assert!(!mcp_upstream_moved(
            &asset,
            AssetType::Ssh,
            "other",
            2222,
            &json!({})
        ));
        assert!(!mcp_upstream_moved(
            &asset,
            AssetType::Mcp,
            "other",
            443,
            &json!({})
        ));
    }

    #[test]
    fn ticket_is_the_prefix_and_256_random_bits_in_base64url() {
        let ticket = draw_ticket();
        let body = ticket.strip_prefix(TICKET_PREFIX).expect("vbw_ prefix");
        // 32 bytes in unpadded base64url: 43 characters.
        assert_eq!(body.len(), 43);
        assert_eq!(ticket.len(), 47);
        assert!(
            body.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body)
            .expect("base64url");
        assert_eq!(raw.len(), TICKET_RANDOM_BYTES);
    }

    #[test]
    fn two_visits_never_share_a_ticket() {
        let drawn: std::collections::HashSet<String> = (0..2_000).map(|_| draw_ticket()).collect();
        assert_eq!(drawn.len(), 2_000);
    }

    /// The ticket no longer grows with the session token: its length is
    /// a constant, whatever the token weighs.
    #[test]
    fn ticket_length_does_not_depend_on_the_session_token() {
        assert_eq!(draw_ticket().len(), TICKET_PREFIX.len() + 43);
    }

    /// A ticket of the former shape, built from a valid session token,
    /// hashes to something the leaf was never given: it names no visit.
    #[test]
    fn attack_ticket_derived_from_a_token_is_not_accepted() {
        let token_wire = b"session-token-wire-bytes-of-a-live-visit";
        let former = format!(
            "{TICKET_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token_wire)
        );
        for _ in 0..200 {
            let ticket = draw_ticket();
            let sent_to_leaf = blake3::hash(ticket.as_bytes());
            assert_ne!(blake3::hash(former.as_bytes()), sent_to_leaf);
            // And the ticket holds no byte run of the token.
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(ticket.strip_prefix(TICKET_PREFIX).unwrap())
                .unwrap();
            assert!(
                !token_wire
                    .windows(8)
                    .any(|w| raw.windows(8).any(|r| r == w))
            );
        }
    }

    /// Battle: tickets drawn from many threads at once stay distinct.
    #[test]
    fn battle_concurrent_draws_never_collide() {
        let handles: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(|| (0..500).map(|_| draw_ticket()).collect::<Vec<_>>()))
            .collect();
        let mut all = std::collections::HashSet::new();
        for handle in handles {
            for ticket in handle.join().expect("draw thread") {
                assert!(all.insert(ticket), "two visits drew the same ticket");
            }
        }
        assert_eq!(all.len(), 4_000);
    }

    proptest::proptest! {
        /// Whatever the bytes of a session token, the ticket of the
        /// former shape built from them is not the ticket that was
        /// drawn, and does not hash to what the leaf is given.
        #[test]
        fn former_shape_ticket_never_matches_a_drawn_one(
            token in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)
        ) {
            let former = format!(
                "{TICKET_PREFIX}{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&token)
            );
            let ticket = draw_ticket();
            proptest::prop_assert_ne!(&former, &ticket);
            proptest::prop_assert_ne!(
                blake3::hash(former.as_bytes()),
                blake3::hash(ticket.as_bytes())
            );
            proptest::prop_assert_eq!(ticket.len(), 47);
        }
    }

    /// No code builds a ticket from a session token any more, and the
    /// opening of a visit draws its ticket without looking at the token.
    #[test]
    fn no_ticket_is_built_from_a_session_token() {
        let source = include_str!("mcp_session.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert!(!production.contains("fn bearer_from_session_token"));
        assert!(production.contains("let bearer = draw_ticket();"));
        let body = production
            .split("pub fn draw_ticket() -> String {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("draw_ticket body");
        assert!(
            !body.contains("token"),
            "draw_ticket takes nothing from a token"
        );
        assert!(body.contains("OsRng"));
        // The token still reaches the leaf, over IPC, next to the hash
        // of the ticket.
        assert!(production.contains("vbw_hash,"));
        assert!(production.contains("session_token,"));
    }

    #[test]
    fn test_clamp_ttl_default() {
        assert_eq!(clamp_ttl(None), DEFAULT_MCP_SESSION_SECS);
    }

    #[test]
    fn test_clamp_ttl_floor() {
        assert_eq!(clamp_ttl(Some(1)), 30);
    }

    #[test]
    fn test_clamp_ttl_ceiling() {
        assert_eq!(clamp_ttl(Some(999_999)), DEFAULT_MCP_SESSION_SECS);
    }

    #[test]
    fn test_clamp_ttl_honours_rule_cap() {
        assert_eq!(clamp_ttl_capped(None, Some(900), None), 900);
        assert_eq!(clamp_ttl_capped(Some(3600), Some(120), None), 120);
        assert_eq!(
            clamp_ttl_capped(Some(999_999), Some(7200), None),
            DEFAULT_MCP_SESSION_SECS,
            "appliance default still caps when the rule is wider"
        );
        assert_eq!(
            clamp_ttl_capped(Some(3600), Some(10), None),
            10,
            "rule cap below the 30s floor is still honoured"
        );
    }

    #[test]
    fn test_clamp_ttl_appliance_max_replaces_hidden_3600() {
        assert_eq!(clamp_ttl_capped(Some(999_999), None, Some(7200)), 7200);
        assert_eq!(clamp_ttl_capped(None, None, Some(7200)), 7200);
        assert_eq!(clamp_ttl_capped(None, Some(7200), Some(3600)), 3600);
        assert_eq!(clamp_ttl_capped(None, Some(7200), Some(7200)), 7200);
        assert_eq!(clamp_ttl_capped(None, Some(900), Some(7200)), 900);
        assert_eq!(clamp_appliance_max(10), 30);
        assert_eq!(clamp_appliance_max(99_999), TOKEN_CAP_SECS);
    }

    /// Phase C: `suspend` is a valid `envelope_on_exceed` when Resume is shipped.
    #[test]
    fn suspend_literal_allowed_for_envelope() {
        let src = include_str!("mcp_session.rs");
        assert!(
            src.contains("\"suspend\""),
            "Phase C must allow envelope_on_exceed=suspend from asset config"
        );
    }

    #[test]
    fn credential_ciphertext_empty_ok() {
        assert!(
            credential_ciphertext_from_password(None)
                .unwrap()
                .is_empty()
        );
        assert!(
            credential_ciphertext_from_password(Some(""))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn credential_ciphertext_plaintext_refused() {
        let err = credential_ciphertext_from_password(Some("sk-live-plain"))
            .expect_err("plaintext must fail");
        assert!(matches!(err, AppError::Validation(_)), "got: {err:?}");
    }

    #[test]
    fn credential_ciphertext_envelope_ok() {
        let blob = credential_ciphertext_from_password(Some("v1:SGVsbG8=")).unwrap();
        assert_eq!(blob, b"v1:SGVsbG8=");
    }
}
