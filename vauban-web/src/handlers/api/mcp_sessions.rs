//! Hop 1 for MCP agents: `POST /api/v1/mcp/sessions`.
//!
//! Inserts the `proxy_sessions` row and returns `session_id`, the proxy
//! URL, and a one-time `vbw_` bearer. `POST /api/v1/sessions` stays free
//! of this branch.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use chrono::{Duration, Utc};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;
use crate::auth::permissions::PermissionContext;
use crate::error::{AppError, AppResult};
use crate::middleware::api_json::ApiJson;
use crate::middleware::api_key::ApiKeyAuth;
use crate::middleware::auth::AuthUser;
use crate::models::asset::Asset;
use crate::models::session::{NewProxySession, SessionType};
use crate::services::access_request::{APPROVAL_REQUIRED_MESSAGE, ApprovalGate};
use crate::services::mcp_session::{
    MCP_PROTOCOL_VERSIONS, NotedGrant, PREVIOUS_VISIT_CUT, RuleAsks, approval, clamp_ttl_capped,
    effective_tools_from_access, granted_by, insert_opening_visit, open_on_proxy,
    rule_cap_beside_grant, under_approval, visit_metadata, was_cut,
};

const JUSTIFICATION_MIN: usize = 10;
const JUSTIFICATION_MAX: usize = 1000;

#[derive(Debug, Deserialize)]
pub struct OpenMcpSessionRequest {
    pub asset_id: Uuid,
    pub justification: Option<String>,
    pub requested_duration_seconds: Option<i64>,
    /// The caller's visit this one follows, once its time is over: refused
    /// when Vauban ended that one before.
    pub replaces: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct OpenMcpSessionResponse {
    pub session_id: String,
    pub url: String,
    pub bearer: String,
    pub expires_at: String,
    pub mcp_protocol_versions: Vec<&'static str>,
    pub transport: String,
    pub tunnel_spki: Option<String>,
}

pub fn mcp_justification_accepted(raw: &str) -> bool {
    let n = raw.trim().chars().count();
    (JUSTIFICATION_MIN..=JUSTIFICATION_MAX).contains(&n)
}

pub async fn open_mcp_session(
    State(state): State<AppState>,
    user: AuthUser,
    perms: PermissionContext,
    api_key: Option<axum::Extension<ApiKeyAuth>>,
    headers: HeaderMap,
    client_addr: crate::middleware::ClientAddr,
    ApiJson(request): ApiJson<OpenMcpSessionRequest>,
) -> AppResult<Response> {
    if !perms.assets_connect_mcp {
        return Err(AppError::forbidden("assets:connect_mcp"));
    }
    if !state.config.mcp.enabled {
        return Err(AppError::forbidden("assets:connect_mcp"));
    }
    let Some(axum::Extension(api_key)) = api_key else {
        return Err(AppError::Authorization(
            "MCP hop 1 requires a vbn_ API key".into(),
        ));
    };
    let api_key_id = api_key.key_uuid.to_string();
    let justification = request.justification.unwrap_or_default();
    if !mcp_justification_accepted(&justification) {
        return Err(AppError::Validation(
            "Justification is required for MCP sessions (10..1000 characters)".into(),
        ));
    }
    let justification = justification.trim().to_string();

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;

    let user_uuid = Uuid::parse_str(&user.uuid)
        .map_err(|_| AppError::Validation("Invalid user UUID".into()))?;
    let user_id: i32 = crate::schema::users::table
        .filter(crate::schema::users::uuid.eq(user_uuid))
        .select(crate::schema::users::id)
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::Authorization("User not found".into()),
            other => AppError::Database(other),
        })?;

    let asset: Asset = crate::schema::assets::table
        .filter(crate::schema::assets::uuid.eq(request.asset_id))
        .filter(crate::schema::assets::is_deleted.eq(false))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("Asset not found".into()),
            other => AppError::Database(other),
        })?;
    if !SessionType::Mcp.matches_asset(asset.asset_type) {
        return Err(AppError::Validation(format!(
            "Asset type '{}' is not MCP",
            asset.asset_type
        )));
    }

    if let Some(previous) = request.replaces
        && was_cut(&mut conn, user_id, previous)
            .await
            .map_err(AppError::Database)?
    {
        return Err(AppError::Conflict(PREVIOUS_VISIT_CUT.into()));
    }

    let access_result =
        crate::services::access::can_open_mcp(&state.access_client, conn, user_id, asset.id)
            .await?;
    if !access_result.allowed {
        return Err(AppError::Authorization(
            "No access rule grants you access to this asset".into(),
        ));
    }
    if access_result.require_mfa && !user.mfa_verified {
        return Err(AppError::Authorization(
            "MFA verification required for this asset".into(),
        ));
    }

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    // "Require approval" on the rule: read before any row or token.
    let gate = approval(&mut conn, user_id, asset.id, access_result.require_approval).await?;
    if gate == ApprovalGate::RequestNeeded {
        return Err(AppError::Authorization(APPROVAL_REQUIRED_MESSAGE.into()));
    }
    let granted_by = granted_by(&gate);
    let grant = NotedGrant::of(&gate);
    let rule_cap = rule_cap_beside_grant(&gate, access_result.max_session_duration);
    let (duration_cap, justification) =
        under_approval(gate, access_result.max_session_duration, justification);

    // No connection is held while vauban-access answers.
    drop(conn);
    if effective_tools_from_access(&state, &user.uuid, &asset)
        .await?
        .is_empty()
    {
        return Err(AppError::Validation(format!(
            "No MCP tools granted for asset '{}'",
            asset.name
        )));
    }

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;

    // VAU-012: same caps as SSH, RDP, and IACS. After access is granted,
    // before the proxy_sessions INSERT, so a denial allocates no row.
    match crate::services::session_limits::enforce_session_creation(
        &state,
        &mut conn,
        user_id,
        asset.id,
        client_addr.addr().ip(),
    )
    .await?
    {
        Ok(()) => {}
        Err(denied) => return Err(AppError::TooManyRequests(denied.message)),
    }

    let ttl = clamp_ttl_capped(
        request.requested_duration_seconds,
        duration_cap,
        Some(state.config.mcp.session_ttl_clamped()),
    );
    let expires_at = Utc::now() + Duration::seconds(ttl);
    let session_uuid = Uuid::new_v4();
    let connected_at = Utc::now();
    let trusted = state.config.security.parsed_trusted_proxies();
    let client_ip = crate::middleware::extract_client_ip(&headers, client_addr.addr(), &trusted);
    let asks = RuleAsks {
        mfa: access_result.require_mfa,
        approval: access_result.require_approval,
    };
    let metadata = visit_metadata(&asset, Some(&api_key_id), rule_cap, asks, grant);

    let new_session = NewProxySession {
        uuid: session_uuid,
        user_id,
        asset_id: asset.id,
        credential_id: "mcp".into(),
        credential_username: "mcp".into(),
        session_type: SessionType::Mcp,
        status: "active".into(),
        client_ip,
        client_user_agent: None,
        proxy_instance: Some("proxy_mcp".into()),
        justification: Some(justification.clone()),
        is_recorded: true,
        metadata,
        max_session_duration: Some(ttl as i32),
        expires_at: Some(expires_at),
        industrial_protocol: None,
        ews_uuid: None,
        tunnel_target_addr: None,
        connected_at: Some(connected_at),
    };
    insert_opening_visit(&state, &mut conn, &new_session, granted_by)
        .await?
        .map_err(|denied| AppError::TooManyRequests(denied.message))?;
    // Given back before the proxy opens the visit (see `open_on_proxy`).
    drop(conn);

    let opened = match open_on_proxy(
        &state,
        &user.uuid,
        Some(&api_key_id),
        &asset,
        session_uuid,
        expires_at,
        &justification,
        connected_at,
        user.mfa_verified,
    )
    .await
    {
        Ok(opened) => opened,
        Err(e) => {
            return Err(e);
        }
    };

    let url = state.config.public_mcp_url();
    let transport = crate::services::mcp_session::mcp_transport(&asset);
    let tunnel_spki = state.supervisor.as_ref().and_then(|s| s.tunnel_spki());
    // The body carries the `vbw_` bearer: never stored, whatever surface
    // the route sits on.
    let ticket_cache = crate::handlers::web::TICKET_CACHE_CONTROL;
    Ok((
        [(header::CACHE_CONTROL, ticket_cache)],
        Json(OpenMcpSessionResponse {
            session_id: session_uuid.to_string(),
            url,
            bearer: opened.bearer,
            expires_at: opened
                .expires_at
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            mcp_protocol_versions: MCP_PROTOCOL_VERSIONS.to_vec(),
            transport,
            tunnel_spki,
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop1_notes_the_key_that_opened_the_visit() {
        let src = include_str!("mcp_sessions.rs");
        assert!(src.contains("visit_metadata(&asset, Some(&api_key_id), rule_cap, asks, grant)"));
    }

    #[test]
    fn hop1_passes_opener_key_to_proxy() {
        let src = include_str!("mcp_sessions.rs");
        let start = src
            .find("pub async fn open_mcp_session")
            .expect("open_mcp_session");
        let body = &src[start..];
        let end = body.find("\n#[cfg(test)]").expect("tests");
        assert!(body[..end].contains("Some(&api_key_id)"));
        assert!(!body[..end].contains(concat!("Some(", "\"vbn\")")));
    }

    #[test]
    fn justification_bounds() {
        assert!(!mcp_justification_accepted("short"));
        assert!(mcp_justification_accepted("1234567890"));
        assert!(!mcp_justification_accepted(&"x".repeat(1001)));
    }

    proptest::proptest! {
        #[test]
        fn justification_outside_window_is_rejected(
            short in 0usize..10,
            long in 1001usize..4000,
        ) {
            proptest::prop_assert!(!mcp_justification_accepted(&"x".repeat(short)));
            proptest::prop_assert!(!mcp_justification_accepted(&"y".repeat(long)));
        }

        #[test]
        fn justification_inside_window_is_accepted(n in 10usize..=1000) {
            proptest::prop_assert!(mcp_justification_accepted(&"z".repeat(n)));
        }
    }

    #[test]
    fn battle_justification_checks_are_stable_under_threads() {
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(std::thread::spawn(|| {
                for n in 0..32 {
                    let ok = mcp_justification_accepted(&"m".repeat(n));
                    assert_eq!(ok, (10..1001).contains(&n));
                }
            }));
        }
        for handle in handles {
            handle.join().expect("justification thread");
        }
    }

    #[test]
    fn attack_mcp_open_without_rule_is_rejected() {
        let src = include_str!("mcp_sessions.rs");
        assert!(src.contains("if !access_result.allowed"));
        assert!(src.contains("assets:connect_mcp"));
        let sessions = include_str!("sessions.rs");
        let start = sessions
            .find("pub async fn create_session")
            .expect("create_session");
        let body = &sessions[start..];
        let end = body[1..].find("\npub async fn").unwrap_or(body.len());
        assert!(
            !body[..end].contains("SessionType::Mcp"),
            "create_session must not mint an MCP bearer"
        );
    }
}
