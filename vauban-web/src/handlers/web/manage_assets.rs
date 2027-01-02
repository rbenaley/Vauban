//! Admin-only "Manage Assets" handlers — issue #27 asset zone split.
//!
//! These handlers serve the `/assets/manage/*` admin sub-tree and are
//! gated by [`crate::auth::PermissionContext::assets_manage`]. The user
//! zone (connect, request access) lives in
//! [`crate::handlers::web::assets`] and never invokes any code path
//! defined here.
//!
//! # Defence-in-depth
//!
//! Every public handler in this module asserts `perms.assets_manage` at
//! the top of its body, BEFORE any DB lookup, regardless of the routing
//! middleware that already gates the entire `/assets/manage` nest. This
//! double-check guarantees that:
//!
//! - if a future route registration leaks one of these handlers outside
//!   the nest, the gate still holds;
//! - the per-route 403 happens **before** any oracle (the asset
//!   existence check, the connection_config decryption) — anti-
//!   enumeration by construction.
//!
//! # No session can ever be opened from this module
//!
//! Source-level CI tests in `tests/web/manage_assets_no_session_test.rs`
//! enforce that this file (and every `templates/assets/manage/*.html`
//! template) never references `connect-rdp`, `connect_ssh`, `/connect"`,
//! `submit_access_request`, `request-access`, `/sessions/request`,
//! `wss://` or `WebSocket`. The admin zone is structurally session-free.
use super::rule_form::named_texts;
use super::*;
use crate::models::asset::{Asset, AssetStatus, AssetType};
use crate::services::announced::Announced;
use crate::services::asset_credentials::{KeyPair, apply_mcp_transport, seal, seal_failure};
use crate::services::mcp_lost_answer::{ASSET_CHANGE_UNKNOWN, Fate};
use crate::services::mcp_rule_audit::OUTCOME_UNKNOWN;
use crate::services::mcp_rule_audit::RuleChange;
use crate::services::text_limits::NAME_MAX;

const ASSETS_PER_PAGE: i64 = 30;

/// Asset create form page (admin zone).
pub async fn asset_create_form(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    jar: CookieJar,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    query: axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<impl IntoResponse, AppError> {
    use crate::templates::assets::asset_create::{AssetCreateForm, AssetCreateTemplate};

    if !perms.assets_manage {
        return Err(AppError::Authorization(
            "Only administrators can create assets".to_string(),
        ));
    }

    let user = Some(user_context_from_auth(&auth_user));
    let flash_messages: Vec<crate::templates::base::FlashMessage> = incoming_flash
        .messages()
        .iter()
        .map(|m| crate::templates::base::FlashMessage {
            level: m.level.clone(),
            message: m.message.clone(),
        })
        .collect();
    let base = BaseTemplate::new("New Asset".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/assets/manage")
        .with_messages(flash_messages);
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let csrf_token = jar
        .get(crate::middleware::csrf::CSRF_COOKIE_NAME)
        .map(|c| c.value().to_string())
        .unwrap_or_default();

    // Gateways are listed only when a SQL asset can be created.
    let sql_gateways = if state.config.ssh.database.enabled {
        let mut conn = state
            .db_pool
            .get()
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
        crate::services::db_route::gateway_options(&mut conn)
            .await
            .map_err(AppError::Database)?
    } else {
        Vec::new()
    };

    let q = &query.0;
    let form = AssetCreateForm {
        name: q.get("name").cloned().unwrap_or_default(),
        hostname: q.get("hostname").cloned().unwrap_or_default(),
        port: q.get("port").and_then(|p| p.parse().ok()).unwrap_or(22),
        // A link chooses among the known values only: the page reads both in
        // its scripts.
        asset_type: q
            .get("asset_type")
            .map_or(AssetType::Ssh, |t| AssetType::parse_or_ssh(t))
            .as_str()
            .to_string(),
        status: q
            .get("status")
            .and_then(|s| crate::models::asset::AssetStatus::parse_strict(s))
            .unwrap_or(crate::models::asset::AssetStatus::Online)
            .as_str()
            .to_string(),
        description: q.get("description").cloned(),
        ..Default::default()
    };

    let template = AssetCreateTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        form,
        csrf_token,
        asset_types: AssetType::select_options_with_sql(
            state.config.industrial.enabled,
            state.config.ssh.database.enabled,
        ),
        ntlm_denied: state.config.rdp.ntlm_policy == shared::messages::NtlmPolicy::Deny,
        remote_guard_outbound_identity_allowed: state
            .config
            .rdp
            .remote_guard_outbound_identity
            .grants_outbound_identity(),
        sql_gateways,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

fn create_form_draft_path(form: &CreateAssetWebForm) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::from("/assets/manage/new?"));
    ser.append_pair("name", form.name.trim());
    ser.append_pair("hostname", form.hostname.trim());
    ser.append_pair("port", &form.port.to_string());
    ser.append_pair("asset_type", form.asset_type.trim());
    ser.append_pair("status", form.status.trim());
    if let Some(desc) = form.description.as_deref().filter(|s| !s.is_empty()) {
        ser.append_pair("description", desc);
    }
    ser.finish()
}

/// Form data for creating an asset via web form (admin zone).
#[derive(Debug, serde::Deserialize)]
pub struct CreateAssetWebForm {
    pub name: String,
    pub hostname: String,
    pub port: i32,
    pub asset_type: String,
    pub status: String,
    pub description: Option<String>,
    pub csrf_token: String,
    pub ssh_username: Option<String>,
    pub ssh_auth_type: Option<String>,
    pub ssh_password: Option<String>,
    pub ssh_private_key: Option<String>,
    /// OpenSSH **public** key pasted by the operator for the `existing`
    /// key source. Stored in clear; verified against the pasted private
    /// key (their fingerprints must match). Ignored for the `generated`
    /// source (Vauban mints and stores its own public key).
    pub ssh_public_key: Option<String>,
    pub ssh_passphrase: Option<String>,
    /// SSH key source: `generated` (Vauban mints an Ed25519 pair) or
    /// `existing` (operator imports a public/private key pair). Only
    /// meaningful when `ssh_auth_type == "ssh_key"`.
    pub ssh_key_source: Option<String>,
    /// Optional Windows AD domain for RDP authentication.
    ///
    /// Stored as `connection_config.domain` and consumed by
    /// `vauban-proxy-rdp` (see `SessionConfig.domain`). Ignored for
    /// non-RDP `asset_type` values to keep the JSONB blob protocol-clean.
    pub rdp_domain: Option<String>,
    /// RDP NLA auth mode: `ntlm` (default), `kerberos`,
    /// `kerberos_restricted_admin` or `kerberos_remote_guard`. Stored as
    /// `connection_config.rdp_auth_mode`. Ignored for non-RDP assets.
    pub rdp_auth_mode: Option<String>,
    /// MCP upstream SPKI pin (`SHA256:<base64>`), stored as
    /// `connection_config.mcp_upstream_tls_spki`. Ignored for non-MCP assets.
    pub mcp_tls_spki: Option<String>,
    /// Hop-2 transport for an MCP asset: `direct` or `tunnel`.
    pub mcp_transport: Option<String>,
    /// `on` tells the MCP upstream who is behind each visit; stored as
    /// `connection_config.forward_identity_headers`. Ignored for non-MCP assets.
    pub mcp_forward_identity: Option<String>,
    /// The secret an MCP upstream wants in `Authorization: Bearer`, stored
    /// as `connection_config.password`, sealed for the asset. Ignored for
    /// non-MCP assets (see `form_password`).
    pub mcp_upstream_secret: Option<String>,
    /// Route of a SQL asset: `direct_tls`, `ssh_tls` or `ssh_loopback`.
    /// With the five fields below, checked by `services::db_route`;
    /// refused on an asset that is not MySQL or PostgreSQL.
    pub db_route_mode: Option<String>,
    /// UUID of the SSH asset used as a gateway.
    pub db_gateway_asset_uuid: Option<String>,
    /// Name the certificate of the engine must carry.
    pub db_tls_server_name: Option<String>,
    /// Private CA of the asset, PEM.
    pub db_tls_ca_pem: Option<String>,
    /// SHA-256 of the engine's leaf certificate.
    pub db_tls_cert_pin: Option<String>,
    /// Initial database.
    pub db_database: Option<String>,
}

/// `on` turns identity forwarding on and any other answer turns it off.
/// Blank keeps the stored setting.
fn apply_mcp_forward_identity(
    config: &mut serde_json::Value,
    asset_type: crate::models::asset::AssetType,
    raw: Option<&str>,
) {
    use crate::models::asset::AssetType;
    if asset_type != AssetType::Mcp {
        return;
    }
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let Some(obj) = config.as_object_mut() else {
        return;
    };
    obj.insert(
        "forward_identity_headers".to_string(),
        serde_json::Value::Bool(raw == "on"),
    );
}

/// The account the form may set for this asset type. Vauban never signs in
/// to an MCP server with an account and the form has no such field: one
/// posted anyway is ignored.
fn submitted_account(
    asset_type: crate::models::asset::AssetType,
    submitted: Option<&str>,
) -> Option<&str> {
    submitted.filter(|_| asset_type != crate::models::asset::AssetType::Mcp)
}

/// Handle asset creation form submission (admin zone).
pub async fn create_asset_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    Form(form): Form<CreateAssetWebForm>,
) -> Response {
    let flash = incoming_flash.flash();

    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(flash.error("Invalid CSRF token"), "/assets/manage/new");
    }

    if !perms.assets_manage {
        return flash_redirect(
            flash.error("Only administrators can create assets"),
            "/assets/manage",
        );
    }

    if form.name.trim().is_empty() {
        return flash_redirect(flash.error("Asset name is required"), "/assets/manage/new");
    }
    if form.hostname.trim().is_empty() {
        return flash_redirect(flash.error("Hostname is required"), "/assets/manage/new");
    }
    if let Err(msg) = super::validate_hostname_format(form.hostname.trim()) {
        return flash_redirect(flash.error(msg), &create_form_draft_path(&form));
    }
    if form.port < 1 || form.port > 65535 {
        return flash_redirect(
            flash.error("Port must be between 1 and 65535"),
            "/assets/manage/new",
        );
    }

    // Closed vocabulary: reject unknown statuses instead of persisting
    // them verbatim (the display-side `AssetStatus::parse` fallback to
    // `Unknown` must never become a storage-side laundering path).
    if AssetStatus::parse_strict(&form.status).is_none() {
        return flash_redirect(
            flash.error(format!(
                "Unknown status: {:?}. Must be one of online, offline, maintenance, unknown",
                form.status
            )),
            "/assets/manage/new",
        );
    }

    let parsed_asset_type = match AssetType::parse(&form.asset_type) {
        Ok(t) => t,
        Err(_) => {
            return flash_redirect(
                flash.error(format!(
                    "Unknown asset type: {:?}. Must be one of {:?}",
                    form.asset_type,
                    AssetType::ALL
                        .iter()
                        .map(|a| a.as_str())
                        .collect::<Vec<_>>()
                )),
                "/assets/manage/new",
            );
        }
    };

    // Industrial kill-switch (layer 4 of 4): refuse to create an IACS
    // asset while the master switch is off. The form `<select>` is
    // already filtered (layer 3); a hand-crafted POST is the only way
    // to reach here, and we reject with a flash error rather than
    // accept-then-hide. Mirrors `api::manage_assets::create_asset`.
    if !state.config.industrial.enabled && parsed_asset_type.is_iacs() {
        return flash_redirect(
            flash.error("Industrial assets cannot be created while industrial.enabled = false"),
            "/assets/manage",
        );
    }

    if let Err(msg) = validate_auth_inputs(
        parsed_asset_type,
        form.ssh_auth_type.as_deref(),
        form.ssh_private_key.as_deref(),
        form.ssh_passphrase.as_deref(),
    ) {
        return flash_redirect(flash.error(msg), "/assets/manage/new");
    }

    if let Err(msg) = validate_required_credentials(
        parsed_asset_type,
        form.ssh_auth_type.as_deref(),
        form.ssh_password.as_deref(),
        form.ssh_private_key.as_deref(),
        form.ssh_key_source.as_deref(),
        form.ssh_public_key.as_deref(),
    ) {
        return flash_redirect(flash.error(msg), "/assets/manage/new");
    }

    let password = match super::form_password(
        parsed_asset_type,
        form.ssh_password.as_deref(),
        form.mcp_upstream_secret.as_deref(),
    ) {
        Ok(p) => p,
        Err(msg) => return flash_redirect(flash.error(msg), &create_form_draft_path(&form)),
    };
    // An upstream secret never rests in clear: without a vault to seal it
    // for the asset, it is refused (SSH / RDP keep their own posture).
    if parsed_asset_type == AssetType::Mcp && password.is_some() && state.vault_client.is_none() {
        return flash_redirect(
            flash.error(super::MCP_UPSTREAM_SECRET_NEEDS_VAULT),
            &create_form_draft_path(&form),
        );
    }

    // Kerberos RDP requires an FQDN target (SPN TERMSRV/<fqdn>) and a
    // DNS-form domain (the realm): reject an IP-literal hostname, a missing
    // domain or a NetBIOS short name fail-closed, before persisting anything.
    // An unknown mode is refused, not folded into NTLM.
    if parsed_asset_type == AssetType::Rdp
        && let Err(e) = crate::services::rdp_auth_mode::resolve(
            form.rdp_auth_mode.as_deref(),
            form.rdp_domain.as_deref(),
            None,
            &form.hostname,
        )
    {
        return flash_redirect(flash.error(e.to_string()), "/assets/manage/new");
    }

    // Resolve the SSH key material for the `ssh_key` auth mode.
    //
    // - `generated`: Vauban mints a fresh Ed25519 pair server-side. The
    //   private key is sealed in the vault downstream; the public key is
    //   stored in clear.
    // - `existing`: the operator pastes BOTH halves (public + private).
    //   We strictly verify they form a matching pair (same decoder as the
    //   proxy's auth path, so a key accepted here is decodable at
    //   session-open). The operator's public-key line is stored verbatim
    //   in clear; the private key + passphrase are sealed in the vault.
    //
    // `eff_*` own their strings so they outlive the borrow in
    // `build_connection_config`.
    let mut eff_private_key: Option<String> = form.ssh_private_key.clone();
    let mut eff_public_key: Option<String> = None;
    if parsed_asset_type == AssetType::Ssh && form.ssh_auth_type.as_deref() == Some("ssh_key") {
        let pair = match form.ssh_key_source.as_deref().map(str::trim) {
            Some("generated") => KeyPair::generate(form.ssh_username.as_deref(), &form.hostname),
            // `existing`: verify the pasted public/private pair.
            _ => KeyPair::import(
                form.ssh_public_key.as_deref().unwrap_or(""),
                form.ssh_private_key.as_deref().unwrap_or(""),
                form.ssh_passphrase.as_deref(),
            ),
        };
        match pair {
            Ok(pair) => {
                eff_private_key = Some(pair.private_key);
                eff_public_key = Some(pair.public_key);
            }
            Err(message) => return flash_redirect(flash.error(message), "/assets/manage/new"),
        }
    }

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Database connection error: {}", e);
            return flash_redirect(
                flash.error("Database connection error"),
                "/assets/manage/new",
            );
        }
    };

    let account = submitted_account(parsed_asset_type, form.ssh_username.as_deref());
    let connection_username = account
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("root");

    use crate::schema::assets::dsl as a;

    let now = chrono::Utc::now();

    let (sanitized_name, sanitized_description) = match named_texts(
        ("Asset name", NAME_MAX),
        &form.name,
        form.description.clone(),
        None,
    ) {
        Ok(texts) => texts,
        Err(said) => return flash_redirect(flash.error(said), &create_form_draft_path(&form)),
    };

    let mut connection_config = build_connection_config(
        parsed_asset_type,
        account,
        form.ssh_auth_type.as_deref(),
        password,
        eff_private_key.as_deref(),
        form.ssh_passphrase.as_deref(),
        form.rdp_domain.as_deref(),
        form.ssh_key_source.as_deref(),
        eff_public_key.as_deref(),
        form.rdp_auth_mode.as_deref(),
    );
    if parsed_asset_type == crate::models::asset::AssetType::Mcp
        && let Err(msg) =
            super::apply_mcp_tls_spki(&mut connection_config, form.mcp_tls_spki.as_deref())
    {
        return flash_redirect(flash.error(msg), &create_form_draft_path(&form));
    }
    apply_mcp_transport(
        &mut connection_config,
        parsed_asset_type,
        form.mcp_transport.as_deref(),
    );
    apply_mcp_forward_identity(
        &mut connection_config,
        parsed_asset_type,
        form.mcp_forward_identity.as_deref(),
    );
    // A forwarding asset gets its identity signing pair only when the vault
    // can seal it: a private key never rests in clear in the database.
    // Without a vault the open is refused until a key is sealed.
    let minted = state.vault_client.is_some()
        && crate::services::mcp_identity_key::ensure_identity_key(&mut connection_config);

    // Route of a SQL asset. Same service as the API: the gateway is
    // looked up and checked, the route validated, the anchors written
    // next to the sealed password. Route fields on any other asset
    // are refused.
    let db_fields = crate::services::db_route::fields_from_form(
        form.db_route_mode.as_deref(),
        form.db_gateway_asset_uuid.as_deref(),
        form.db_tls_server_name.as_deref(),
        form.db_tls_ca_pem.as_deref(),
        form.db_tls_cert_pin.as_deref(),
        form.db_database.as_deref(),
        // The role as typed: a blank account is not turned into
        // `root` for a SQL asset, it is asked for.
        if parsed_asset_type.is_sql() {
            form.ssh_username.as_deref()
        } else {
            None
        },
    );
    let db_route = if parsed_asset_type.is_sql() {
        if !state.config.ssh.database.enabled {
            return flash_redirect(
                flash.error(crate::services::db_route::DbRouteRefusal::ListenerOff.to_string()),
                "/assets/manage/new",
            );
        }
        let gateway_id = match db_fields.db_gateway_asset_uuid.as_deref() {
            Some(named) => match crate::services::db_route::load_gateway(&mut conn, named).await {
                Ok(id) => Some(id),
                Err(e) => {
                    return flash_redirect(
                        flash.error(e.to_string()),
                        &create_form_draft_path(&form),
                    );
                }
            },
            None => None,
        };
        match crate::services::db_route::resolve(
            &db_fields,
            form.hostname.trim(),
            gateway_id,
            state.config.ssh.database.allow_loopback_targets,
        ) {
            Ok(resolved) => {
                crate::services::db_route::apply_config(&mut connection_config, &resolved);
                Some(resolved)
            }
            Err(e) => {
                return flash_redirect(flash.error(e.to_string()), &create_form_draft_path(&form));
            }
        }
    } else {
        if let Err(e) = crate::services::db_route::refuse_on_non_sql(&db_fields) {
            return flash_redirect(flash.error(e.to_string()), &create_form_draft_path(&form));
        }
        None
    };

    // Issue #17: every create produces a fresh UUID. Soft-deleted rows
    // are tombstones (audit-only) and must NEVER be reactivated -- the
    // `assets_no_resurrection_trg` trigger and the irreversible-delete
    // policy (RG-ASS-04) make any other path a security regression.
    // Uniqueness is now enforced on the asset `name` among active rows
    // (idx_assets_name_active); the same host/port/account may be
    // registered under several distinct names. Minted before the
    // credentials are sealed: they are sealed for this asset.
    let new_uuid = ::uuid::Uuid::new_v4();
    // MCP identity forwarding turned on, or a pair made: audited before
    // the asset is written, with the fingerprint of the public key
    // (never the seed).
    let forwarding = crate::services::mcp_identity_key::forwarding_audit_details(
        &new_uuid.to_string(),
        None,
        &connection_config,
        minted,
    );

    // No connection is held while the vault and the audit answer.
    drop(conn);
    // Without a vault, a new secret stops the creation.
    if let Err(e) = seal(
        state.vault_client.as_deref(),
        &mut connection_config,
        &serde_json::Value::Null,
        (parsed_asset_type, &new_uuid),
    )
    .await
    {
        return flash_redirect(flash.error(seal_failure(&e)), "/assets/manage/new");
    }
    if let Some(ref details) = forwarding
        && let Err(e) = crate::services::mcp_identity_key::audit_forwarding_first(
            &state,
            &auth_user.uuid,
            details,
        )
        .await
    {
        tracing::error!(error = %e, "asset not created: identity forwarding audit not confirmed");
        return flash_redirect(
            flash.error(super::AUDIT_REFUSED_MESSAGE),
            "/assets/manage/new",
        );
    }

    // An asset is in the audit log before it exists.
    let change = RuleChange::server_created(new_uuid, &sanitized_name, &auth_user.uuid);
    let refused = change.announce(&state).await.err();
    let ready = match refused {
        Some(said) => Err((said, "audit_not_confirmed")),
        None => match state.db_pool.get().await {
            Ok(conn) => Ok(conn),
            Err(e) => {
                tracing::error!(error = %e, "asset not created: no database connection");
                change.not_written(&state).await;
                Err((
                    "Database connection error. Please try again.",
                    "not_created",
                ))
            }
        },
    };
    let mut conn = match ready {
        Ok(conn) => conn,
        Err((said, reason)) => {
            if let Some(ref details) = forwarding {
                crate::services::mcp_identity_key::correct_forwarding(
                    &state,
                    &auth_user.uuid,
                    details,
                    reason,
                )
                .await;
            }
            return flash_redirect(flash.error(said), "/assets/manage/new");
        }
    };

    // Issue #22 — stamp the audit pair on creation so the
    // Metadata UI surfaces "Created by" / "Updated by" without
    // ever needing to fall back to the muted em-dash for assets
    // born after this change. A `None` here only happens if the
    // session JWT no longer maps to a live user row; we let the
    // INSERT proceed (audit columns are `Nullable<Int4>`) so a
    // transient lookup miss never blocks a legitimate create.
    let actor_id =
        crate::services::audit_authors::resolve_actor_id(&mut conn, &auth_user.uuid).await;

    let mut result = diesel::insert_into(a::assets)
        .values((
            a::uuid.eq(new_uuid),
            a::name.eq(&sanitized_name),
            a::hostname.eq(form.hostname.trim()),
            a::port.eq(form.port),
            a::asset_type.eq(parsed_asset_type),
            a::status.eq(&form.status),
            a::description.eq(&sanitized_description),
            a::connection_config.eq(connection_config),
            a::connection_username.eq(db_route
                .as_ref()
                .map_or(connection_username, |r| r.sql_role.as_str())),
            a::is_deleted.eq(false),
            a::created_by_id.eq(actor_id),
            a::updated_by_id.eq(actor_id),
            a::created_at.eq(now),
            a::updated_at.eq(now),
            a::db_route_mode.eq(db_route.as_ref().map(|r| r.route.mode().as_str())),
            a::ssh_gateway_asset_id.eq(db_route.as_ref().and_then(|r| r.route.gateway_asset_id())),
            a::db_tls_server_name.eq(db_route
                .as_ref()
                .and_then(|r| r.route.tls_server_name().map(str::to_string))),
            // A new route starts at revision 1.
            a::db_route_revision.eq(db_route.as_ref().map(|_| 1)),
        ))
        .execute(&mut conn)
        .await;
    drop(conn);

    let mut why = "not_created";
    if let Err(e) = &result {
        match change.write_failed(&state, e).await {
            Fate::Made(()) => result = Ok(1),
            Fate::Unknown => why = OUTCOME_UNKNOWN,
            Fate::NotMade => {}
        }
    }
    if result.is_err()
        && let Some(ref details) = forwarding
    {
        crate::services::mcp_identity_key::correct_forwarding(
            &state,
            &auth_user.uuid,
            details,
            why,
        )
        .await;
    }
    match result {
        Ok(_) => flash_redirect(
            flash.success(format!("Asset '{}' created successfully", sanitized_name)),
            &format!("/assets/manage/{}", new_uuid),
        ),
        Err(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        )) => flash_redirect(
            flash.error("An asset with this name already exists. Choose a different name"),
            "/assets/manage/new",
        ),
        Err(e) => {
            tracing::error!("Failed to create asset: {}", e);
            if why == OUTCOME_UNKNOWN {
                return flash_redirect(flash.error(ASSET_CHANGE_UNKNOWN), "/assets/manage");
            }
            flash_redirect(flash.error("Failed to create asset"), "/assets/manage/new")
        }
    }
}

/// Manage Assets list page (admin zone).
///
/// Shows every asset (including those the caller has no access rule for)
/// with full CRUD action affordances per row. The user-facing list at
/// `/assets` is at [`crate::handlers::web::assets::asset_list`] and is
/// filtered by access rules and shows Connect/Request — NOT
/// View/Edit/Delete.
pub async fn manage_asset_list(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, AppError> {
    use crate::services::list_filters::{opt_filter, paginate, parse_page};
    use crate::templates::assets::manage::{ManageAssetItem, ManageAssetListTemplate};

    if !perms.assets_manage {
        return Err(AppError::Authorization(
            "Only administrators can manage assets".to_string(),
        ));
    }

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("Manage Assets".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/assets/manage")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    let search_filter = opt_filter(&params, "search");
    let type_filter = opt_filter(&params, "type");
    let status_filter = opt_filter(&params, "status");
    let page = parse_page(&params);

    let mut count_query = schema_assets::table
        .filter(schema_assets::is_deleted.eq(false))
        .into_boxed();

    // Industrial kill-switch (layer 2 of 4): when `industrial.enabled
    // = false`, every `iacs_*` row is filtered out at the DB level so
    // the admin /assets/manage list does not surface industrial assets
    // while the master switch is off. Anti-enumeration on detail/edit/
    // delete is layer 4 (404 in `asset_detail` / `asset_edit_form` /
    // `update_asset_web` / `delete_asset_web`). Pinned by
    // `every_iacs_db_filter_is_gated_on_industrial_enabled`.
    if !state.config.industrial.enabled {
        count_query =
            count_query.filter(schema_assets::asset_type.ne_all(AssetType::iacs_variants()));
    }
    if let Some(ref search) = search_filter
        && !search.is_empty()
    {
        let pattern = crate::db::like_contains(search);
        count_query = count_query.filter(
            schema_assets::name
                .ilike(pattern.clone())
                .or(schema_assets::hostname.ilike(pattern)),
        );
    }
    if let Some(ref asset_type) = type_filter
        && !asset_type.is_empty()
    {
        match AssetType::parse_filter(asset_type) {
            crate::models::asset::AssetTypeFilter::One(parsed) => {
                count_query = count_query.filter(schema_assets::asset_type.eq(parsed));
            }
            crate::models::asset::AssetTypeFilter::IacsAll => {
                count_query = count_query
                    .filter(schema_assets::asset_type.eq_any(AssetType::iacs_variants()));
            }
            crate::models::asset::AssetTypeFilter::Unknown => {
                count_query = count_query.filter(schema_assets::id.eq(-1));
            }
        }
    }
    if let Some(ref status_val) = status_filter
        && !status_val.is_empty()
    {
        count_query = count_query.filter(schema_assets::status.eq(status_val));
    }

    let total_items: i64 = count_query.count().get_result(&mut conn).await.unwrap_or(0);
    let window = paginate(
        usize::try_from(total_items).unwrap_or(0),
        page,
        usize::try_from(ASSETS_PER_PAGE).unwrap_or(30),
    );

    let mut query = schema_assets::table
        .filter(schema_assets::is_deleted.eq(false))
        .into_boxed();

    // Industrial kill-switch (layer 2 of 4): same DB-level filter as
    // applied to `count_query` above; both queries MUST stay in
    // lock-step.
    if !state.config.industrial.enabled {
        query = query.filter(schema_assets::asset_type.ne_all(AssetType::iacs_variants()));
    }
    if let Some(ref search) = search_filter
        && !search.is_empty()
    {
        let pattern = crate::db::like_contains(search);
        query = query.filter(
            schema_assets::name
                .ilike(pattern.clone())
                .or(schema_assets::hostname.ilike(pattern)),
        );
    }
    if let Some(ref asset_type) = type_filter
        && !asset_type.is_empty()
    {
        match AssetType::parse_filter(asset_type) {
            crate::models::asset::AssetTypeFilter::One(parsed) => {
                query = query.filter(schema_assets::asset_type.eq(parsed));
            }
            crate::models::asset::AssetTypeFilter::IacsAll => {
                query = query.filter(schema_assets::asset_type.eq_any(AssetType::iacs_variants()));
            }
            crate::models::asset::AssetTypeFilter::Unknown => {
                query = query.filter(schema_assets::id.eq(-1));
            }
        }
    }
    if let Some(ref status_val) = status_filter
        && !status_val.is_empty()
    {
        query = query.filter(schema_assets::status.eq(status_val));
    }

    #[allow(clippy::type_complexity)]
    let db_assets: Vec<(
        ::uuid::Uuid,
        String,
        String,
        i32,
        AssetType,
        String,
        serde_json::Value,
        Option<String>,
        Option<i32>,
    )> = query
        .select((
            schema_assets::uuid,
            schema_assets::name,
            schema_assets::hostname,
            schema_assets::port,
            schema_assets::asset_type,
            schema_assets::status,
            schema_assets::connection_config,
            schema_assets::db_route_mode,
            schema_assets::ssh_gateway_asset_id,
        ))
        .order(schema_assets::name.asc())
        .limit(window.limit_i64())
        .offset(window.offset_i64())
        .load(&mut conn)
        .await?;

    let gateway_ids: Vec<i32> = db_assets.iter().filter_map(|row| row.8).collect();
    let gateway_hostnames =
        crate::services::asset_list_identity::load_gateway_hostnames(&mut conn, &gateway_ids)
            .await?;

    let assets: Vec<ManageAssetItem> = db_assets
        .into_iter()
        .map(
            |(
                uuid,
                name,
                hostname,
                port,
                asset_type,
                status,
                config,
                db_route_mode,
                gateway_id,
            )| {
                // Only the mode leaves `connection_config` for the list.
                let identity = crate::services::asset_list_identity::identity_for(
                    asset_type,
                    &hostname,
                    port,
                    &config,
                    db_route_mode.as_deref(),
                    crate::services::asset_list_identity::gateway_hostname_for(
                        db_route_mode.as_deref(),
                        gateway_id,
                        &gateway_hostnames,
                    ),
                );
                ManageAssetItem {
                    uuid,
                    name,
                    hostname,
                    port,
                    is_iacs: identity.is_iacs,
                    iacs_protocol_label: identity.iacs_protocol_label.clone(),
                    asset_type: asset_type.to_string(),
                    status,
                    group_name: None,
                    rdp_auth_label: identity.rdp_auth_label.clone(),
                    rdp_uses_kerberos: identity.rdp_uses_kerberos,
                    identity,
                    list_name_is_link: true,
                }
            },
        )
        .collect();

    let pagination = (total_items > 0).then(|| window.to_pagination());

    let template = ManageAssetListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        assets,
        pagination,
        search: search_filter,
        type_filter,
        status_filter,
        asset_types: AssetType::filter_options_with_sql(
            state.config.industrial.enabled,
            state.config.ssh.database.enabled,
        ),
        statuses: crate::models::asset::AssetStatus::filter_options(),
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// Issue #17 — read-only audit page listing soft-deleted assets.
///
/// Now lives under `/assets/manage/deleted` and is gated by the
/// `assets_manage` permission (was `assets_read` pre-issue #27).
/// Tightening the gate is intentional: the deleted-assets page reveals
/// historical hostnames, which a read-only catalogue user has no
/// legitimate need to see.
pub async fn asset_deleted_list(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, AppError> {
    use crate::services::list_filters::{opt_filter, paginate, parse_page};
    use crate::templates::assets::{AssetDeletedListTemplate, DeletedAssetItem};

    if !perms.assets_manage {
        return Err(AppError::Authorization(
            "Only administrators can view the deleted assets audit page".to_string(),
        ));
    }

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("Deleted Assets".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/assets/manage/deleted")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    // Live search (issue #28 pattern): ILIKE on name / hostname, with
    // `like_contains` escaping so `%`/`_` in the needle stay literal.
    let search_filter = opt_filter(&params, "search");
    let page = parse_page(&params);

    // Industrial kill-switch (layer 2 of 4): even tombstones leak the
    // existence of the industrial surface (hostname, deletion date,
    // IACS protocol label). The audit page hides them while the
    // master switch is off; the rows persist in the DB and resurface
    // automatically when industrial.enabled is flipped back to true.
    let mut count_query = schema_assets::table
        .filter(schema_assets::is_deleted.eq(true))
        .into_boxed();
    if !state.config.industrial.enabled {
        count_query =
            count_query.filter(schema_assets::asset_type.ne_all(AssetType::iacs_variants()));
    }
    if let Some(ref search) = search_filter {
        let pattern = crate::db::like_contains(search);
        count_query = count_query.filter(
            schema_assets::name
                .ilike(pattern.clone())
                .or(schema_assets::hostname.ilike(pattern)),
        );
    }
    let total_items: i64 = count_query.count().get_result(&mut conn).await.unwrap_or(0);
    let window = paginate(
        usize::try_from(total_items).unwrap_or(0),
        page,
        usize::try_from(ASSETS_PER_PAGE).unwrap_or(30),
    );

    let mut rows_query = schema_assets::table
        .filter(schema_assets::is_deleted.eq(true))
        .into_boxed();
    if !state.config.industrial.enabled {
        rows_query =
            rows_query.filter(schema_assets::asset_type.ne_all(AssetType::iacs_variants()));
    }
    if let Some(ref search) = search_filter {
        let pattern = crate::db::like_contains(search);
        rows_query = rows_query.filter(
            schema_assets::name
                .ilike(pattern.clone())
                .or(schema_assets::hostname.ilike(pattern)),
        );
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        ::uuid::Uuid,
        String,
        String,
        i32,
        String,
        AssetType,
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
        Option<i32>,
    )> = rows_query
        .select((
            schema_assets::uuid,
            schema_assets::name,
            schema_assets::hostname,
            schema_assets::port,
            schema_assets::connection_username,
            schema_assets::asset_type,
            schema_assets::deleted_at,
            schema_assets::created_at,
            schema_assets::updated_by_id,
        ))
        .order(schema_assets::deleted_at.desc().nulls_last())
        .then_order_by(schema_assets::name.asc())
        .limit(window.limit_i64())
        .offset(window.offset_i64())
        .load(&mut conn)
        .await?;

    // Issue #22 — bulk-resolve the operator that soft-deleted each
    // tombstone. We reuse `updated_by_id` (re-stamped by
    // `delete_asset_web`) instead of introducing a dedicated
    // `deleted_by_id` column: by contract a tombstone's last write
    // IS the deletion. One round-trip for the whole page, even
    // when many rows share the same admin.
    let actor_ids: Vec<Option<i32>> = rows.iter().map(|r| r.8).collect();
    let authors = crate::services::audit_authors::resolve_authors(&mut conn, &actor_ids).await;

    let assets: Vec<DeletedAssetItem> = rows
        .into_iter()
        .map(
            |(
                uuid,
                name,
                hostname,
                port,
                connection_username,
                asset_type,
                deleted_at,
                created_at,
                updated_by_id,
            )| {
                let deleted_by = updated_by_id.and_then(|id| authors.get(&id).cloned());
                DeletedAssetItem {
                    uuid,
                    name,
                    hostname,
                    port,
                    connection_username,
                    is_iacs: asset_type.is_iacs(),
                    type_label: asset_type.label().to_string(),
                    asset_type: asset_type.to_string(),
                    deleted_at,
                    created_at,
                    deleted_by,
                }
            },
        )
        .collect();

    let pagination = (total_items > 0).then(|| window.to_pagination());

    let template = AssetDeletedListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        assets,
        pagination,
        search: search_filter,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// Admin asset search (HTMX) — gated by `assets_manage`.
///
/// Returns search-suggestion HTML linking to `/assets/manage/{uuid}`.
/// The user-zone catalogue does not expose a search-suggestion endpoint
/// because its only meaningful action ("Connect") is already on every
/// row of the user list itself.
pub async fn asset_search(
    State(state): State<AppState>,
    _auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, AppError> {
    use crate::schema::assets::dsl as a;

    if !perms.assets_manage {
        return Err(AppError::Authorization(
            "Only administrators can search the asset catalogue".to_string(),
        ));
    }

    let query = params.get("search").map(|s| s.trim()).unwrap_or("");
    if query.is_empty() {
        return Ok(Html(String::new()));
    }

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
    let pattern = crate::db::like_contains(query);

    let mut search_query = a::assets
        .filter(a::is_deleted.eq(false))
        .filter(a::name.ilike(&pattern).or(a::hostname.ilike(&pattern)))
        .into_boxed();
    // Industrial kill-switch (layer 2 of 4): the HTMX search-suggestion
    // dropdown is the third gateway into the admin asset catalogue
    // (after the page-level list and the type-filter dropdown). Without
    // this filter, an admin could enumerate IACS hostnames by typing a
    // few characters in the search box while industrial.enabled = false.
    if !state.config.industrial.enabled {
        search_query = search_query.filter(a::asset_type.ne_all(AssetType::iacs_variants()));
    }
    let rows: Vec<(uuid::Uuid, String, String, AssetType, String)> = search_query
        .select((a::uuid, a::name, a::hostname, a::asset_type, a::status))
        .order(a::name.asc())
        .limit(8)
        .load(&mut conn)
        .await?;

    if rows.is_empty() {
        return Ok(Html(String::new()));
    }

    let mut html = String::from(
        r#"<div class="rounded-md bg-white dark:bg-gray-800 shadow ring-1 ring-gray-200 dark:ring-gray-700">
<ul class="divide-y divide-gray-200 dark:divide-gray-700">"#,
    );

    for (asset_uuid, name, hostname, asset_type, status) in rows {
        #[allow(clippy::unwrap_used)]
        let name = askama::filters::escape(&name, askama::filters::Html)
            .unwrap()
            .to_string();
        #[allow(clippy::unwrap_used)]
        let hostname = askama::filters::escape(&hostname, askama::filters::Html)
            .unwrap()
            .to_string();
        let asset_type = asset_type.to_string();
        #[allow(clippy::unwrap_used)]
        let status = askama::filters::escape(&status, askama::filters::Html)
            .unwrap()
            .to_string();
        html.push_str(&format!(
            r#"<li class="p-3 hover:bg-gray-50 dark:hover:bg-gray-700">
<a class="block text-sm" href="/assets/manage/{asset_uuid}">
<div class="font-medium text-gray-900 dark:text-white">{name}</div>
<div class="text-xs text-gray-500 dark:text-gray-400">{hostname} . {asset_type} . {status}</div>
</a>
</li>"#
        ));
    }

    html.push_str("</ul></div>");
    Ok(Html(html))
}

/// The hop-2 tunnel pin is one per appliance; only MCP assets show it.
/// What the detail page says about the route of a SQL asset. `None`
/// for an asset that is not one. A helper of the detail handler, which
/// holds the permission gate: not a handler, and not public.
async fn sql_route_view(
    conn: &mut diesel_async::AsyncPgConnection,
    asset: &crate::models::asset::Asset,
) -> Option<crate::templates::assets::manage::SqlRouteView> {
    use shared::db_mandate::{CONFIG_DATABASE, CONFIG_TLS_CA_PEM, CONFIG_TLS_CERT_PIN};
    use shared::messages::DbRouteMode;

    let stored = crate::services::db_route::stored(asset)?;
    let set = |key: &str| {
        asset
            .connection_config
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let mode = asset.db_route_mode.as_deref().unwrap_or_default();
    let parsed = DbRouteMode::parse(mode);
    let mode_label = match parsed {
        Some(DbRouteMode::DirectTls) => "Direct, verified TLS".to_string(),
        Some(DbRouteMode::SshTls) => "Through an SSH gateway, verified TLS".to_string(),
        Some(DbRouteMode::SshLoopback) => {
            "Through an SSH gateway to its own loopback, no SQL TLS".to_string()
        }
        None => mode.to_string(),
    };
    let gateway = crate::services::db_route::gateway_view(conn, asset.ssh_gateway_asset_id).await;
    let uses_gateway = parsed.is_some_and(DbRouteMode::uses_gateway);
    Some(crate::templates::assets::manage::SqlRouteView {
        mode_label,
        gateway_missing: uses_gateway && gateway.is_none(),
        gateway,
        tls_server_name: asset.db_tls_server_name.clone(),
        has_ca_bundle: set(CONFIG_TLS_CA_PEM).is_some(),
        has_cert_pin: set(CONFIG_TLS_CERT_PIN).is_some(),
        sql_role: asset.connection_username.clone(),
        database: set(CONFIG_DATABASE),
        revision: asset.db_route_revision,
        problem: stored.err().map(|e| e.to_string()),
    })
}

pub fn mcp_tunnel_spki_for(asset_type: &AssetType, pin: Option<String>) -> Option<String> {
    if matches!(asset_type, AssetType::Mcp) {
        pin
    } else {
        None
    }
}

/// Asset detail page (admin zone).
///
/// Renders the full administrative detail of an asset. Replaces the
/// pre-issue-#27 `/assets/{uuid}` page that used to show Connect /
/// Request affordances. Connect / Request live exclusively on the user
/// zone list at `/assets`; this page is read-and-CRUD only.
pub async fn asset_detail(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Path(asset_uuid_str): axum::extract::Path<String>,
) -> Response {
    let flash = incoming_flash.flash();

    if !perms.assets_manage {
        return flash_redirect(
            flash.error("Only administrators can view asset details"),
            "/assets",
        );
    }

    // Parse UUID after the gate so a `role:user` cannot probe the route
    // with a malformed UUID and learn the "Invalid identifier" oracle:
    // the gate already rejected them with 403.
    let asset_uuid = match ::uuid::Uuid::parse_str(&asset_uuid_str) {
        Ok(uuid) => uuid,
        Err(_) => {
            return flash_redirect(flash.error("Invalid asset identifier"), "/assets/manage");
        }
    };

    let user = Some(user_context_from_auth(&auth_user));

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                "/assets/manage",
            );
        }
    };

    use crate::schema::asset_asset_groups::dsl as aag;
    use crate::schema::asset_groups::dsl as ag;
    use crate::schema::assets::dsl as a;

    let asset_model: Asset = match a::assets
        .filter(a::uuid.eq(asset_uuid))
        .filter(a::is_deleted.eq(false))
        .select(Asset::as_select())
        .first(&mut conn)
        .await
    {
        Ok(row) => row,
        Err(diesel::result::Error::NotFound) => {
            return flash_redirect(flash.error("Asset not found"), "/assets/manage");
        }
        Err(_) => {
            return flash_redirect(
                flash.error("Database error. Please try again."),
                "/assets/manage",
            );
        }
    };

    // Industrial kill-switch (layer 4 of 4): anti-enumeration on
    // IACS asset detail. We collapse to the same "Asset not found"
    // flash a missing UUID would yield, so the caller cannot
    // distinguish "this UUID does not exist" from "this UUID is IACS
    // and `industrial.enabled = false`". Mirrors `asset_edit_form`
    // and `update_asset_web`.
    if !state.config.industrial.enabled && asset_model.asset_type.is_iacs() {
        return flash_redirect(flash.error("Asset not found"), "/assets/manage");
    }

    let asset_name = asset_model.name.clone();

    // Extract SSH host key fingerprint and mismatch status from
    // connection_config so the admin sees the current pinning state
    // and can fix a mismatch via "Fetch host key" without ever
    // reaching the Connect path (admin zone is session-free).
    let asset_connection_config = &asset_model.connection_config;
    let ssh_host_key_fingerprint = asset_connection_config
        .get("ssh_host_key_fingerprint")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let ssh_host_key_mismatch = asset_connection_config
        .get("ssh_host_key_mismatch")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // VAU-001: surface the RDP server-certificate pinning state so the admin
    // can fetch / re-pin the certificate from the detail page.
    let rdp_server_cert_fingerprint = asset_connection_config
        .get("rdp_server_cert_fingerprint")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let rdp_server_cert_mismatch = asset_connection_config
        .get("rdp_server_cert_mismatch")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mcp_tunnel_spki = mcp_tunnel_spki_for(
        &asset_model.asset_type,
        state.supervisor.as_ref().and_then(|s| s.tunnel_spki()),
    );

    let sql_route = sql_route_view(&mut conn, &asset_model).await;
    let gateway_hostname = sql_route
        .as_ref()
        .and_then(|route| route.gateway.as_ref())
        .map(|gateway| gateway.hostname.as_str());
    let identity = crate::services::asset_list_identity::identity_for(
        asset_model.asset_type,
        &asset_model.hostname,
        asset_model.port,
        &asset_model.connection_config,
        asset_model.db_route_mode.as_deref(),
        gateway_hostname,
    );

    let group_rows: Vec<(String, ::uuid::Uuid)> = aag::asset_asset_groups
        .inner_join(ag::asset_groups.on(aag::asset_group_id.eq(ag::id)))
        .filter(aag::asset_id.eq(asset_model.id))
        .filter(ag::is_deleted.eq(false))
        .select((ag::name, ag::uuid))
        .load(&mut conn)
        .await
        .unwrap_or_default();

    let (group_name, group_uuid): (Option<String>, Option<String>) = if group_rows.is_empty() {
        (None, None)
    } else {
        let names = group_rows
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        (
            Some(names),
            group_rows[..].first().map(|(_, u)| u.to_string()),
        )
    };

    // Resolve the audit-author pair (issue #22). One DB round-trip
    // covers both ids; on failure, render falls back to "—" so a
    // transient DB blip on the lookup never fails the detail page.
    let (created_by, updated_by) = crate::services::audit_authors::resolve_audit_pair(
        &mut conn,
        asset_model.created_by_id,
        asset_model.updated_by_id,
    )
    .await;

    // A key says more than its owner: a script created this asset.
    let created_with_key = match asset_model.created_by_api_key_uuid {
        None => None,
        Some(key) => {
            use crate::schema::api_keys;
            let known: Option<(String, String)> = api_keys::table
                .filter(api_keys::uuid.eq(key))
                .select((api_keys::name, api_keys::key_prefix))
                .first(&mut conn)
                .await
                .ok();
            Some(known.map_or_else(
                || "an API key that no longer exists".to_string(),
                |(name, prefix)| format!("API key {name} ({prefix}...)"),
            ))
        }
    };

    let iacs_protocol_label = asset_model
        .asset_type
        .iacs_protocol()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();

    let asset = crate::templates::assets::manage::ManageAssetDetail {
        uuid: asset_model.uuid.to_string(),
        name: asset_name.clone(),
        hostname: asset_model.hostname.clone(),
        endpoint_label: identity.endpoint_label,
        port: asset_model.port,
        asset_type: asset_model.asset_type.to_string(),
        badge_label: asset_model.asset_type.badge_label().to_string(),
        type_label: asset_model.asset_type.label().to_string(),
        is_iacs: asset_model.asset_type.is_iacs(),
        iacs_protocol_label,
        status: asset_model.status.clone(),
        group_name,
        group_uuid,
        description: asset_model.description.clone(),
        created_at: crate::utils::format_local(asset_model.created_at, browser_tz.0),
        updated_at: crate::utils::format_local(asset_model.updated_at, browser_tz.0),
        created_by,
        updated_by,
        created_with_key,
        ssh_host_key_fingerprint,
        ssh_host_key_mismatch,
        rdp_server_cert_fingerprint,
        rdp_server_cert_mismatch,
        identity_refused: {
            use crate::models::asset::TrustAnchorFlag;
            TrustAnchorFlag::McpServerCertMismatch.is_raised(asset_connection_config)
                || TrustAnchorFlag::SqlServerCertMismatch.is_raised(asset_connection_config)
        },
        mcp_tunnel_spki,
        sql_route,
    };

    let flash_messages: Vec<crate::templates::base::FlashMessage> = incoming_flash
        .messages()
        .iter()
        .map(|m| crate::templates::base::FlashMessage {
            level: m.level.clone(),
            message: m.message.clone(),
        })
        .collect();

    let base = BaseTemplate::new(
        format!("{} - Manage Asset", asset_name),
        user.clone(),
        browser_tz.0,
    )
    .with_current_path("/assets/manage")
    .with_messages(flash_messages);
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = crate::templates::assets::manage::ManageAssetDetailTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        asset,
    };

    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(_) => flash_redirect(flash.error("Failed to render page"), "/assets/manage"),
    }
}

/// Asset edit page (admin zone).
pub async fn asset_edit(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
) -> Response {
    let flash = incoming_flash.flash();

    if !perms.assets_manage {
        return flash_redirect(
            flash.error("Only administrators can edit assets"),
            "/assets",
        );
    }

    let user = Some(user_context_from_auth(&auth_user));

    let flash_messages: Vec<crate::templates::base::FlashMessage> = incoming_flash
        .messages()
        .iter()
        .map(|m| crate::templates::base::FlashMessage {
            level: m.level.clone(),
            message: m.message.clone(),
        })
        .collect();

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                "/assets/manage",
            );
        }
    };

    let asset_uuid = match ::uuid::Uuid::parse_str(&uuid_str) {
        Ok(uuid) => uuid,
        Err(_) => {
            return flash_redirect(flash.error("Invalid asset identifier"), "/assets/manage");
        }
    };

    use crate::schema::assets::dsl as a;

    #[allow(clippy::type_complexity)]
    let asset_row: (
        ::uuid::Uuid,
        String,
        String,
        i32,
        AssetType,
        String,
        Option<String>,
        serde_json::Value,
        String,
        (Option<String>, Option<i32>, Option<String>, Option<i32>),
        chrono::DateTime<chrono::Utc>,
    ) = match a::assets
        .filter(a::uuid.eq(asset_uuid))
        .filter(a::is_deleted.eq(false))
        .select((
            a::uuid,
            a::name,
            a::hostname,
            a::port,
            a::asset_type,
            a::status,
            a::description,
            a::connection_config,
            a::connection_username,
            (
                a::db_route_mode,
                a::ssh_gateway_asset_id,
                a::db_tls_server_name,
                a::db_route_revision,
            ),
            a::updated_at,
        ))
        .first(&mut conn)
        .await
    {
        Ok(row) => row,
        Err(diesel::result::Error::NotFound) => {
            return flash_redirect(flash.error("Asset not found"), "/assets/manage");
        }
        Err(_) => {
            return flash_redirect(
                flash.error("Database error. Please try again."),
                "/assets/manage",
            );
        }
    };

    let (
        asset_uuid_val,
        asset_name,
        asset_hostname,
        asset_port,
        asset_type_val,
        asset_status,
        asset_description,
        asset_connection_config,
        ssh_username,
        (db_route_mode, db_gateway_id, db_tls_server_name, db_route_revision),
        asset_updated_at,
    ) = asset_row;

    let page_version = edit_page_version(&ShownAsset {
        asset_type: asset_type_val,
        updated_at: asset_updated_at,
        texts: [
            &asset_name,
            &asset_hostname,
            &asset_status,
            asset_description.as_deref().unwrap_or_default(),
            &ssh_username,
        ],
        port: asset_port,
        route: (
            db_route_mode.as_deref(),
            db_gateway_id,
            db_tls_server_name.as_deref(),
        ),
        config: &asset_connection_config,
    });

    // Route of a SQL asset, as stored. The gateway is shown by UUID,
    // the way the form names it.
    let (sql_route, sql_gateways) = if asset_type_val.is_sql() {
        let gateway_uuid = match db_gateway_id {
            Some(id) => a::assets
                .filter(a::id.eq(id))
                .select(a::uuid)
                .first::<::uuid::Uuid>(&mut conn)
                .await
                .map(|u| u.to_string())
                .unwrap_or_default(),
            None => String::new(),
        };
        let text = |key: &str| {
            asset_connection_config
                .get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let route = crate::templates::assets::asset_edit::SqlRouteEdit {
            mode: db_route_mode
                .as_deref()
                .and_then(shared::db_mandate::DbRouteMode::parse)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default(),
            gateway_uuid,
            tls_server_name: db_tls_server_name.unwrap_or_default(),
            tls_ca_pem: text(shared::db_mandate::CONFIG_TLS_CA_PEM),
            tls_cert_pin: text(shared::db_mandate::CONFIG_TLS_CERT_PIN),
            database: text(shared::db_mandate::CONFIG_DATABASE),
            revision: db_route_revision.unwrap_or(0),
        };
        let gateways = crate::services::db_route::gateway_options(&mut conn)
            .await
            .unwrap_or_default();
        (Some(route), gateways)
    } else {
        (None, Vec::new())
    };

    // Industrial kill-switch (layer 4 of 4): anti-enumeration on
    // IACS asset edit. Same flash as a missing UUID; the caller
    // cannot distinguish "this UUID does not exist" from "this UUID
    // is IACS and `industrial.enabled = false`". Mirrors
    // `asset_detail` and `update_asset_web`.
    if !state.config.industrial.enabled && asset_type_val.is_iacs() {
        return flash_redirect(flash.error("Asset not found"), "/assets/manage");
    }

    let ssh_auth_type = asset_connection_config
        .get("auth_type")
        .and_then(|v| v.as_str())
        .unwrap_or("password")
        .to_string();
    let has_secret = |key: &str| {
        asset_connection_config
            .get(key)
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
    };
    let has_password = has_secret("password");
    let has_private_key = has_secret("private_key");
    let has_passphrase = has_secret("passphrase");
    let ssh_key_source = asset_connection_config
        .get("ssh_key_source")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let ssh_public_key = asset_connection_config
        .get("ssh_public_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string());
    let ssh_pubkey_pushed = asset_connection_config
        .get("ssh_pubkey_pushed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ssh_host_key_fingerprint = asset_connection_config
        .get("ssh_host_key_fingerprint")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let rdp_server_cert_fingerprint = asset_connection_config
        .get("rdp_server_cert_fingerprint")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let rdp_domain = asset_connection_config
        .get("domain")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let rdp_auth_mode = super::normalize_rdp_auth_mode(
        asset_connection_config
            .get("rdp_auth_mode")
            .and_then(|v| v.as_str()),
    );
    let mcp_tls_spki = asset_connection_config
        .get("mcp_upstream_tls_spki")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let mcp_tools = crate::services::mcp_discover::catalog_from_config(&asset_connection_config)
        .iter()
        .map(|t| crate::templates::assets::asset_edit::McpToolRow::from_tool(t, browser_tz.0))
        .collect();
    let mcp_instructions =
        crate::services::mcp_discover::instructions_from_config(&asset_connection_config)
            .as_ref()
            .map(|e| {
                crate::templates::assets::asset_edit::McpInstructionsRow::from_entry(
                    e,
                    browser_tz.0,
                )
            });

    let asset = crate::templates::assets::asset_edit::AssetEdit {
        uuid: asset_uuid_val.to_string(),
        name: asset_name.clone(),
        hostname: asset_hostname,
        port: asset_port,
        asset_type: asset_type_val.to_string(),
        is_iacs: asset_type_val.is_iacs(),
        badge_label: asset_type_val.badge_label().to_string(),
        status: asset_status,
        description: asset_description,
        ssh_username,
        ssh_auth_type,
        has_password,
        has_private_key,
        has_passphrase,
        ssh_key_source,
        ssh_public_key,
        ssh_pubkey_pushed,
        ssh_host_key_fingerprint,
        rdp_server_cert_fingerprint,
        rdp_domain,
        rdp_auth_mode,
        mcp_tls_spki,
        mcp_transport: match asset_connection_config
            .get("transport")
            .and_then(|v| v.as_str())
            .map(str::trim)
        {
            Some("tunnel") => "tunnel".to_string(),
            _ => "direct".to_string(),
        },
        mcp_forward_identity: crate::services::mcp_session::mcp_forward_identity(
            &asset_connection_config,
        ),
        version: Some(page_version),
        mcp_identity_public_key: crate::services::mcp_identity_key::identity_public_key(
            &asset_connection_config,
        ),
        mcp_identity_fingerprint: crate::services::mcp_identity_key::identity_key_fingerprint(
            &asset_connection_config,
        ),
        mcp_tools,
        mcp_instructions,
        mcp_approve_all_digest: crate::services::mcp_discover::approve_all_digest(
            &asset_connection_config,
        ),
        mcp_approve_all_count: crate::services::mcp_discover::approvable_count(
            &asset_connection_config,
        ),
        sql_route,
    };

    let base = BaseTemplate::new(
        format!("Edit {} - Asset", asset_name),
        user.clone(),
        browser_tz.0,
    )
    .with_current_path("/assets/manage")
    .with_messages(flash_messages);
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = AssetEditTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        asset,
        iacs_asset_types: AssetType::iacs_select_options(),
        ntlm_denied: state.config.rdp.ntlm_policy == shared::messages::NtlmPolicy::Deny,
        remote_guard_outbound_identity_allowed: state
            .config
            .rdp
            .remote_guard_outbound_identity
            .grants_outbound_identity(),
        sql_gateways,
    };

    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(_) => flash_redirect(flash.error("Failed to render page"), "/assets/manage"),
    }
}

/// Form data for updating an asset (admin web form).
#[derive(Debug, serde::Deserialize)]
pub struct UpdateAssetForm {
    /// The version of the asset the page showed ([`edit_page_version`]).
    pub version: Option<String>,
    pub name: String,
    pub hostname: String,
    pub port: i32,
    pub status: String,
    pub description: Option<String>,
    pub csrf_token: String,
    #[serde(alias = "vbn_account")]
    pub ssh_username: Option<String>,
    pub ssh_auth_type: Option<String>,
    #[serde(alias = "vbn_secret")]
    pub ssh_password: Option<String>,
    pub ssh_private_key: Option<String>,
    /// OpenSSH **public** key pasted by the operator for the `existing`
    /// key source (stored in clear; verified against the pasted private
    /// key). See `CreateAssetWebForm::ssh_public_key`.
    pub ssh_public_key: Option<String>,
    #[serde(alias = "vbn_secret_phrase")]
    pub ssh_passphrase: Option<String>,
    /// SSH key source: `generated` | `existing` (see `CreateAssetWebForm`).
    pub ssh_key_source: Option<String>,
    pub rdp_domain: Option<String>,
    pub mcp_transport: Option<String>,
    /// See `CreateAssetWebForm::mcp_forward_identity`. Blank keeps the
    /// stored setting.
    pub mcp_forward_identity: Option<String>,
    /// RDP NLA auth mode: `ntlm` | `kerberos_restricted_admin` | `kerberos`
    /// | `kerberos_remote_guard` (see `CreateAssetWebForm::rdp_auth_mode`).
    pub rdp_auth_mode: Option<String>,
    /// Present on IACS asset edits; selects the industrial protocol.
    pub asset_type: Option<String>,
    /// MCP upstream SPKI pin (see `CreateAssetWebForm::mcp_tls_spki`).
    /// Blank keeps the stored pin.
    pub mcp_tls_spki: Option<String>,
    /// See `CreateAssetWebForm::mcp_upstream_secret`. Blank keeps the
    /// stored secret.
    #[serde(alias = "vbn_upstream_secret")]
    pub mcp_upstream_secret: Option<String>,
    /// `on` removes the stored upstream secret (MCP only).
    pub mcp_upstream_secret_remove: Option<String>,
    /// Route of a SQL asset (see `CreateAssetWebForm::db_route_mode`).
    /// The edit form sends the whole route: a field it sends blank is
    /// an absent field, not "keep the stored one".
    pub db_route_mode: Option<String>,
    pub db_gateway_asset_uuid: Option<String>,
    pub db_tls_server_name: Option<String>,
    pub db_tls_ca_pem: Option<String>,
    pub db_tls_cert_pin: Option<String>,
    pub db_database: Option<String>,
    /// `on`: the stored secret of a SQL asset goes to the server the new
    /// route names.
    pub confirm_route_change: Option<String>,
}

/// Form data for deleting an asset (admin web form).
#[derive(Debug, serde::Deserialize)]
pub struct DeleteAssetForm {
    pub csrf_token: String,
}

/// CSRF-only form payload for HTMX actions (admin web).
#[derive(Debug, serde::Deserialize)]
pub struct CsrfOnlyForm {
    pub csrf_token: String,
}

/// The fields of an asset its edit page shows, and would write back.
struct ShownAsset<'a> {
    asset_type: AssetType,
    updated_at: chrono::DateTime<chrono::Utc>,
    texts: [&'a str; 5],
    port: i32,
    route: (Option<&'a str>, Option<i32>, Option<&'a str>),
    config: &'a serde_json::Value,
}

/// What names the version of an asset an edit page shows.
///
/// An MCP server: `updated_at`, stamped by every edit and every pin. The
/// others: a digest of what the page would write back. Their page pins the
/// host key and pushes the public key by itself, which stamps the asset too,
/// and must not make its own save fail.
fn edit_page_version(shown: &ShownAsset<'_>) -> String {
    use sha2::{Digest, Sha256};
    if shown.asset_type == AssetType::Mcp {
        return shown.updated_at.timestamp_micros().to_string();
    }
    let mut config = shown.config.clone();
    if let Some(fields) = config.as_object_mut() {
        fields.remove("ssh_pubkey_pushed");
        use crate::models::asset::TrustAnchorFlag;
        for flag in TrustAnchorFlag::ALL {
            fields.remove(flag.key());
        }
        for flag in TrustAnchorFlag::PINNED_APART {
            fields.remove(flag.pin_key());
            fields.remove(flag.fingerprint_key());
        }
    }
    let all = serde_json::json!([shown.texts, shown.port, shown.route, config]);
    hex::encode(Sha256::digest(all.to_string().as_bytes()))
}

/// Update asset handler (admin zone).
#[allow(clippy::too_many_arguments)]
pub async fn update_asset_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    axum::extract::Form(form): axum::extract::Form<UpdateAssetForm>,
) -> Response {
    let flash = incoming_flash.flash();
    let secret = state.config.secret_key.expose_secret().as_bytes();
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Invalid CSRF token. Please refresh the page and try again."),
            &format!("/assets/manage/{uuid_str}/edit"),
        );
    }

    if !perms.assets_manage {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Only administrators can modify assets"),
            &format!("/assets/manage/{uuid_str}"),
        );
    }

    let asset_uuid = match ::uuid::Uuid::parse_str(&uuid_str) {
        Ok(uuid) => uuid,
        Err(_) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Invalid asset identifier"),
                &format!("/assets/manage/{uuid_str}/edit"),
            );
        }
    };

    if form.name.trim().is_empty() {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Asset name is required"),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }
    if form.hostname.trim().is_empty() {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Hostname is required"),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }
    if let Err(msg) = super::validate_hostname_format(form.hostname.trim()) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(msg),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }
    if form.port < 1 || form.port > 65535 {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Port must be between 1 and 65535"),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }

    // Closed vocabulary: reject unknown statuses instead of persisting
    // them verbatim (see create_asset_web).
    if AssetStatus::parse_strict(&form.status).is_none() {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(format!(
                "Unknown status: {:?}. Must be one of online, offline, maintenance, unknown",
                form.status
            )),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Database connection error. Please try again."),
                &format!("/assets/manage/{asset_uuid}/edit"),
            );
        }
    };

    use crate::schema::assets::dsl as a;
    use chrono::Utc;

    let existing: Result<crate::models::asset::Asset, _> = a::assets
        .filter(a::uuid.eq(asset_uuid))
        .filter(a::is_deleted.eq(false))
        .first(&mut conn)
        .await;

    // Given back before the vault, the audit or the visits to cut are
    // waited for: none of them may starve the pool, or wait for it.
    drop(conn);

    let existing = match existing {
        Ok(asset) => asset,
        Err(e) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error(crate::error::row_gone_or_unread(&e, "Asset not found")),
                "/assets/manage",
            );
        }
    };
    // The page shows one version of the asset. Saved over another one, it
    // would put back what somebody changed since.
    let version = edit_page_version(&ShownAsset {
        asset_type: existing.asset_type,
        updated_at: existing.updated_at,
        texts: [
            &existing.name,
            &existing.hostname,
            &existing.status,
            existing.description.as_deref().unwrap_or_default(),
            &existing.connection_username,
        ],
        port: existing.port,
        route: (
            existing.db_route_mode.as_deref(),
            existing.ssh_gateway_asset_id,
            existing.db_tls_server_name.as_deref(),
        ),
        config: &existing.connection_config,
    });
    if let Some(shown) = form.version.as_deref()
        && shown != version
    {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(crate::models::asset::ASSET_CHANGED_MESSAGE),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }

    // Industrial kill-switch (layer 4 of 4): anti-enumeration on
    // IACS asset update. Same flash as a missing UUID; the caller
    // cannot distinguish "this UUID does not exist" from "this UUID
    // is IACS and `industrial.enabled = false`".
    if !state.config.industrial.enabled && existing.asset_type.is_iacs() {
        return htmx_or_flash_redirect(&headers, flash.error("Asset not found"), "/assets/manage");
    }

    let effective_asset_type =
        match AssetType::resolve_edit_asset_type(existing.asset_type, form.asset_type.as_deref()) {
            Ok(t) => t,
            Err(e) => {
                return htmx_or_flash_redirect(
                    &headers,
                    flash.error(e.to_string()),
                    &format!("/assets/manage/{asset_uuid}/edit"),
                );
            }
        };

    if let Err(msg) = validate_auth_inputs(
        effective_asset_type,
        form.ssh_auth_type.as_deref(),
        form.ssh_private_key.as_deref(),
        form.ssh_passphrase.as_deref(),
    ) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(msg),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }

    let blank = |o: Option<&str>| o.map(str::trim).is_none_or(str::is_empty);
    let existing_field = |k: &str| {
        existing
            .connection_config
            .get(k)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    };
    let effective_password = if blank(form.ssh_password.as_deref()) {
        existing_field("password")
    } else {
        form.ssh_password.as_deref()
    };
    let effective_private_key = if blank(form.ssh_private_key.as_deref()) {
        existing_field("private_key")
    } else {
        form.ssh_private_key.as_deref()
    };
    let effective_public_key = if blank(form.ssh_public_key.as_deref()) {
        existing_field("ssh_public_key")
    } else {
        form.ssh_public_key.as_deref()
    };
    let effective_auth_type = form
        .ssh_auth_type
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            existing
                .connection_config
                .get("auth_type")
                .and_then(|v| v.as_str())
        });
    let effective_key_source = form
        .ssh_key_source
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            existing
                .connection_config
                .get("ssh_key_source")
                .and_then(|v| v.as_str())
        });
    if let Err(msg) = validate_required_credentials(
        effective_asset_type,
        effective_auth_type,
        effective_password,
        effective_private_key,
        effective_key_source,
        effective_public_key,
    ) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(msg),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }

    // Resolve SSH key material on UPDATE. We deliberately do NOT
    // regenerate or re-derive a key on an unrelated edit (description,
    // status, ...): the public key round-trips untouched via option-A
    // semantics in `compute_updated_connection_config`. We only act when
    // the operator either pasted a NEW key pair (verify pub+priv) or
    // switched a credential-less row into the `generated` source (mint a
    // fresh pair). `eff_*_key` own their strings.
    let mut eff_update_private_key: Option<String> = form.ssh_private_key.clone();
    let mut eff_update_public_key: Option<String> = None;
    if effective_asset_type == AssetType::Ssh && effective_auth_type == Some("ssh_key") {
        let pasted_new_key = !blank(form.ssh_private_key.as_deref());
        let pasted_new_public = !blank(form.ssh_public_key.as_deref());
        let has_existing_private = existing_field("private_key").is_some();
        if pasted_new_key {
            // Import / rotate: verify the pasted public/private pair. The
            // public key used for the match is the freshly pasted one when
            // present, otherwise the stored public key (which will only
            // match if the private key was not actually rotated -- a
            // genuine rotation without a matching public key is rejected
            // with a clear fingerprint-mismatch message).
            match KeyPair::import(
                effective_public_key.unwrap_or(""),
                form.ssh_private_key.as_deref().unwrap_or(""),
                form.ssh_passphrase.as_deref(),
            ) {
                Ok(pair) => eff_update_public_key = Some(pair.public_key),
                Err(message) => {
                    return htmx_or_flash_redirect(
                        &headers,
                        flash.error(message),
                        &format!("/assets/manage/{asset_uuid}/edit"),
                    );
                }
            }
        } else if pasted_new_public {
            // A new public key without a new private key cannot be
            // verified against the vault-sealed private key (we never read
            // it back in clear here). Refuse rather than store an
            // unverified public key (strict pair invariant).
            return htmx_or_flash_redirect(
                &headers,
                flash.error(
                    "To change the public key, also paste the matching private key so Vauban \
                     can verify the pair.",
                ),
                &format!("/assets/manage/{asset_uuid}/edit"),
            );
        } else if effective_key_source == Some("generated") && !has_existing_private {
            // Switching a credential-less row into the generated source.
            let account = form
                .ssh_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| existing_field("username"));
            match KeyPair::generate(account, &form.hostname) {
                Ok(pair) => {
                    eff_update_private_key = Some(pair.private_key);
                    eff_update_public_key = Some(pair.public_key);
                }
                Err(message) => {
                    return htmx_or_flash_redirect(
                        &headers,
                        flash.error(message),
                        &format!("/assets/manage/{asset_uuid}/edit"),
                    );
                }
            }
        }
    }

    // Kerberos RDP requires an FQDN target (SPN TERMSRV/<fqdn>) and a
    // DNS-form domain (the realm). Compute the effective mode and domain
    // after the overlay (blank mode ⇒ keep existing) and reject an
    // IP-literal hostname, a missing domain or a NetBIOS short name
    // fail-closed before persisting.
    // `resolve` applies the form's overlay rules (blank mode keeps the
    // stored one, an empty domain clears it, an absent one keeps it) and
    // refuses an unknown mode instead of folding it into NTLM.
    if effective_asset_type == AssetType::Rdp
        && let Err(e) = crate::services::rdp_auth_mode::resolve(
            form.rdp_auth_mode.as_deref(),
            form.rdp_domain.as_deref(),
            Some(&existing.connection_config),
            &form.hostname,
        )
    {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(e.to_string()),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }

    let password = match super::form_password(
        effective_asset_type,
        form.ssh_password.as_deref(),
        form.mcp_upstream_secret.as_deref(),
    ) {
        Ok(p) => p,
        Err(msg) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error(msg),
                &format!("/assets/manage/{asset_uuid}/edit"),
            );
        }
    };
    if effective_asset_type == AssetType::Mcp && password.is_some() && state.vault_client.is_none()
    {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(super::MCP_UPSTREAM_SECRET_NEEDS_VAULT),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }

    let account = submitted_account(effective_asset_type, form.ssh_username.as_deref());
    let mut connection_config = compute_updated_connection_config(
        &existing.connection_config,
        effective_asset_type,
        account,
        form.ssh_auth_type.as_deref(),
        password,
        eff_update_private_key.as_deref(),
        form.ssh_passphrase.as_deref(),
        form.rdp_domain.as_deref(),
        form.ssh_key_source.as_deref(),
        eff_update_public_key.as_deref(),
        form.rdp_auth_mode.as_deref(),
    );
    if let Err(msg) = super::apply_mcp_upstream_secret_removal(
        &mut connection_config,
        effective_asset_type,
        form.mcp_upstream_secret_remove.as_deref(),
        password,
    ) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(msg),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }
    if effective_asset_type == crate::models::asset::AssetType::Mcp
        && let Err(msg) =
            super::apply_mcp_tls_spki(&mut connection_config, form.mcp_tls_spki.as_deref())
    {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(msg),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }
    apply_mcp_transport(
        &mut connection_config,
        effective_asset_type,
        form.mcp_transport.as_deref(),
    );
    apply_mcp_forward_identity(
        &mut connection_config,
        effective_asset_type,
        form.mcp_forward_identity.as_deref(),
    );
    // Route of a SQL asset: the form carries the whole route. Checked
    // by the service the API uses; the revision moves when anything a
    // connection is routed by or trusts has changed.
    let edit_path = format!("/assets/manage/{asset_uuid}/edit");
    let db_fields = crate::services::db_route::fields_from_form(
        form.db_route_mode.as_deref(),
        form.db_gateway_asset_uuid.as_deref(),
        form.db_tls_server_name.as_deref(),
        form.db_tls_ca_pem.as_deref(),
        form.db_tls_cert_pin.as_deref(),
        form.db_database.as_deref(),
        if effective_asset_type.is_sql() {
            // A blank account keeps the stored role.
            form.ssh_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(Some(existing.connection_username.as_str()))
        } else {
            None
        },
    );
    // Refused before anything is announced: no line tells an edit that is
    // not made.
    if !effective_asset_type.is_sql()
        && let Err(e) = crate::services::db_route::refuse_on_non_sql(&db_fields)
    {
        return htmx_or_flash_redirect(&headers, flash.error(e.to_string()), &edit_path);
    }
    let (sanitized_name, sanitized_description) = match named_texts(
        ("Asset name", NAME_MAX),
        &form.name,
        form.description.clone(),
        existing.description.as_deref(),
    ) {
        Ok(texts) => texts,
        Err(said) => return htmx_or_flash_redirect(&headers, flash.error(said), &edit_path),
    };
    // A forwarding asset gets its identity signing pair only when the vault
    // can seal it: a private key never rests in clear in the database.
    // Without a vault the open is refused until a key is sealed.
    let minted = state.vault_client.is_some()
        && crate::services::mcp_identity_key::ensure_identity_key(&mut connection_config);
    // MCP identity forwarding turned on or off, or a pair made: audited
    // before the write, with the fingerprint of the public key (never the
    // seed).
    let forwarding = crate::services::mcp_identity_key::forwarding_audit_details(
        &asset_uuid.to_string(),
        Some(&existing.connection_config),
        &connection_config,
        minted,
    );

    // An edit that brings no new secret needs no vault.
    if let Err(e) = seal(
        state.vault_client.as_deref(),
        &mut connection_config,
        &existing.connection_config,
        (effective_asset_type, &asset_uuid),
    )
    .await
    {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(seal_failure(&e)),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }
    if let Some(ref details) = forwarding
        && let Err(e) = crate::services::mcp_identity_key::audit_forwarding_first(
            &state,
            &auth_user.uuid,
            details,
        )
        .await
    {
        tracing::error!(error = %e, "asset not updated: identity forwarding audit not confirmed");
        return htmx_or_flash_redirect(
            &headers,
            flash.error(super::AUDIT_REFUSED_MESSAGE),
            &format!("/assets/manage/{asset_uuid}/edit"),
        );
    }

    let mut new_route_columns: Option<(String, Option<i32>, Option<String>, i32)> = None;
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(e) => {
            tracing::error!(error = %e, "asset not updated: no database connection");
            if let Some(details) = forwarding.as_ref() {
                crate::services::mcp_identity_key::correct_forwarding(
                    &state,
                    &auth_user.uuid,
                    details,
                    "database_error",
                )
                .await;
            }
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Database connection error. Please try again."),
                &edit_path,
            );
        }
    };
    if effective_asset_type.is_sql() {
        let gateway_id = match db_fields.db_gateway_asset_uuid.as_deref() {
            Some(named) => match crate::services::db_route::load_gateway(&mut conn, named).await {
                Ok(id) => Some(id),
                Err(e) => {
                    return htmx_or_flash_redirect(
                        &headers,
                        flash.error(e.to_string()),
                        &edit_path,
                    );
                }
            },
            None => None,
        };
        let resolved = match crate::services::db_route::resolve(
            &db_fields,
            form.hostname.trim(),
            gateway_id,
            state.config.ssh.database.allow_loopback_targets,
        ) {
            Ok(r) => r,
            Err(e) => {
                return htmx_or_flash_redirect(&headers, flash.error(e.to_string()), &edit_path);
            }
        };
        crate::services::db_route::apply_config(&mut connection_config, &resolved);
        let stored = crate::services::db_route::stored(&existing).and_then(Result::ok);
        let revision = match &stored {
            Some(old) => crate::services::db_route::next_revision(
                Some((
                    old,
                    &existing.hostname,
                    existing.port,
                    existing.db_route_revision.unwrap_or(0),
                )),
                &resolved,
                form.hostname.trim(),
                form.port,
            ),
            // The stored columns were not a route: this one replaces
            // them, and nothing bound to the earlier revision stands.
            None => existing.db_route_revision.unwrap_or(0).max(0) + 1,
        };
        new_route_columns = Some((
            resolved.route.mode().as_str().to_string(),
            resolved.route.gateway_asset_id(),
            resolved.route.tls_server_name().map(str::to_string),
            revision,
        ));
    }
    // The stored secret follows the asset wherever it goes: the identity
    // pinned for its target protects it. Of a SQL server, that identity is a
    // setting: who changes it says that the secret goes with it.
    let route_changes = {
        use crate::services::asset_credentials as creds;
        let after = creds::Destination::new(
            effective_asset_type,
            form.hostname.trim(),
            form.port,
            new_route_columns
                .clone()
                .map_or((None, None, None), |(m, g, n, _)| (Some(m), g, n)),
            &connection_config,
        );
        let confirmed = form.confirm_route_change.as_deref() == Some("on");
        let before = creds::Destination::of(&existing);
        creds::forget_refused_sql_server(&before, &after, &mut connection_config);
        match creds::confirmed_route_changes(&existing, &after, &connection_config, confirmed) {
            Ok(changes) => changes,
            Err(said) => {
                return htmx_or_flash_redirect(&headers, flash.error(said), &edit_path);
            }
        }
    };
    // An SSH asset used as a gateway: when its address or its port
    // changes, the SQL assets behind it are re-versioned.
    let gateway_moved = existing.asset_type == AssetType::Ssh
        && (form.hostname.trim() != existing.hostname || form.port != existing.port);

    let updated_username = account
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(&existing.connection_username);

    // Issue #22 — re-stamp the audit actor so the "Updated by"
    // cell on `/assets/manage/{uuid}` reflects the operator that
    // performed the most recent edit, not just the original
    // creator. Best-effort: a `None` collapses to the muted
    // em-dash on render.
    let actor_id =
        crate::services::audit_authors::resolve_actor_id(&mut conn, &auth_user.uuid).await;

    let mcp_upstream_moved = crate::services::mcp_session::mcp_upstream_moved(
        &existing,
        effective_asset_type,
        form.hostname.trim(),
        form.port,
        &connection_config,
    );
    // Every edit of an asset is in the audit log first, with no connection
    // held meanwhile: where sessions go, and the secret Vauban signs in with.
    let stamp = Utc::now();
    let change = if mcp_upstream_moved {
        RuleChange::server_moved(
            &crate::services::mcp_session::mcp_upstream_change_details(
                &existing,
                form.hostname.trim(),
                form.port,
                &connection_config,
            ),
            &auth_user.uuid,
        )
    } else {
        let stamps = (existing.updated_at, stamp);
        RuleChange::server_edited(asset_uuid, stamps, &auth_user.uuid)
            .route_change_confirmed(&route_changes)
    };
    {
        drop(conn);
        let refused = match change.announce(&state).await {
            Err(said) => Some((said, "audit_not_confirmed")),
            Ok(()) => None,
        };
        let again = match refused {
            Some(refused) => Err(refused),
            None => match state.db_pool.get().await {
                Ok(conn) => Ok(conn),
                Err(_) => {
                    change.not_written(&state).await;
                    Err((
                        "Database connection error. Please try again.",
                        "database_error",
                    ))
                }
            },
        };
        conn = match again {
            Ok(conn) => conn,
            Err((said, reason)) => {
                if let Some(details) = forwarding.as_ref() {
                    crate::services::mcp_identity_key::correct_forwarding(
                        &state,
                        &auth_user.uuid,
                        details,
                        reason,
                    )
                    .await;
                }
                return htmx_or_flash_redirect(&headers, flash.error(said), &edit_path);
            }
        };
    }

    // Written only over the row this request read and validated the
    // form against (`updated_at` is stamped by every edit and every
    // pin): a combination of keys is checked against that row, and must
    // not be stored over another one.
    let mut result = diesel::update(
        a::assets
            .filter(a::uuid.eq(asset_uuid))
            .filter(a::updated_at.eq(existing.updated_at)),
    )
    .set((
        a::name.eq(&sanitized_name),
        a::hostname.eq(form.hostname.trim()),
        a::port.eq(form.port),
        a::asset_type.eq(effective_asset_type),
        a::status.eq(&form.status),
        a::description.eq(sanitized_description.as_deref()),
        // What the form changed, applied to the document as it is
        // now: a flag or a pin stored since the asset was read
        // above is kept.
        a::connection_config.eq(crate::models::asset::ConfigPatch::between(
            &existing.connection_config,
            &connection_config,
        )
        .expression()),
        a::connection_username.eq(updated_username),
        a::updated_at.eq(stamp),
        a::updated_by_id.eq(actor_id),
        a::db_route_mode.eq(new_route_columns.as_ref().map(|c| c.0.clone())),
        a::ssh_gateway_asset_id.eq(new_route_columns.as_ref().and_then(|c| c.1)),
        a::db_tls_server_name.eq(new_route_columns.as_ref().and_then(|c| c.2.clone())),
        a::db_route_revision.eq(new_route_columns.as_ref().map(|c| c.3)),
    ))
    .execute(&mut conn)
    .await;
    drop(conn);

    // An audited MCP forwarding change that was not written is corrected; it
    // is written, or not, with the change of server.
    let mut lost = match &result {
        Ok(0) => Some("asset_changed"),
        Err(_) => Some("database_error"),
        Ok(_) => None,
    };
    {
        match &result {
            Ok(0) => change.not_written(&state).await,
            Err(e) => match change.write_failed(&state, e).await {
                Fate::Made(()) => {
                    lost = None;
                    result = Ok(1);
                }
                Fate::Unknown => lost = Some(OUTCOME_UNKNOWN),
                Fate::NotMade => {}
            },
            Ok(_) => {}
        }
    }
    if let (Some(reason), Some(details)) = (lost, forwarding.as_ref()) {
        crate::services::mcp_identity_key::correct_forwarding(
            &state,
            &auth_user.uuid,
            details,
            reason,
        )
        .await;
    }
    match result {
        // No row: the asset was edited, pinned or deleted since it was
        // read above. Nothing is written; an MCP forwarding change
        // audited above was corrected.
        Ok(0) => htmx_or_flash_redirect(
            &headers,
            flash.error(crate::models::asset::ASSET_CHANGED_MESSAGE),
            &format!("/assets/manage/{asset_uuid}/edit"),
        ),
        Ok(_) => {
            if mcp_upstream_moved {
                crate::services::session_termination::end_visits_on_reconfigured_asset(
                    &state,
                    existing.id,
                    actor_id,
                )
                .await;
            }
            if gateway_moved
                && let Err(e) =
                    crate::services::db_route::bump_dependents_of_gateway_in(&state, existing.id)
                        .await
            {
                tracing::error!(asset = %asset_uuid, error = %e, "route revision of dependent SQL assets not moved");
                return htmx_or_flash_redirect(
                    &headers,
                    flash.error(
                        "The asset was updated, but the SQL assets that use it as a gateway \
                         were not re-versioned. Save it again.",
                    ),
                    &edit_path,
                );
            }
            crate::services::mcp_rule_prune::prune_after_asset_change(
                &state,
                existing.id,
                "asset_updated",
            )
            .await;
            htmx_or_flash_redirect(
                &headers,
                flash.success("Asset updated successfully"),
                &format!("/assets/manage/{asset_uuid}"),
            )
        }
        Err(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        )) => htmx_or_flash_redirect(
            &headers,
            flash.error("An asset with this name already exists. Choose a different name"),
            &format!("/assets/manage/{asset_uuid}/edit"),
        ),
        Err(e) => {
            tracing::error!("Failed to update asset: {}", e);
            if lost == Some(OUTCOME_UNKNOWN) {
                if mcp_upstream_moved {
                    // Moved or not: a visit whose server is another one ends.
                    crate::services::mcp_recheck::notify_policy_changed(&state, actor_id).await;
                }
                return htmx_or_flash_redirect(
                    &headers,
                    flash.error(ASSET_CHANGE_UNKNOWN),
                    &edit_path,
                );
            }
            htmx_or_flash_redirect(
                &headers,
                flash.error("Failed to update asset. Please try again."),
                &format!("/assets/manage/{asset_uuid}/edit"),
            )
        }
    }
}

/// Delete asset handler (admin zone).
///
/// Soft-deletes the asset and updates related approvals/sessions.
/// Returns to `/assets/manage` after a successful deletion.
//
// Axum extractors are positional and we have many of them (state, user,
// perms, flash, jar, headers, path, form). Splitting the handler purely
// for the arg count would obscure the linear delete flow; `allow` is
// the right trade-off here.
#[allow(clippy::too_many_arguments)]
pub async fn delete_asset_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<DeleteAssetForm>,
) -> Response {
    let flash = incoming_flash.flash();

    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    let secret = state.config.secret_key.expose_secret().as_bytes();
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Invalid CSRF token. Please refresh the page and try again."),
            &format!("/assets/manage/{}", uuid_str),
        );
    }

    if !perms.assets_manage {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("You do not have permission to delete assets"),
            &format!("/assets/manage/{}", uuid_str),
        );
    }

    let asset_uuid = match ::uuid::Uuid::parse_str(&uuid_str) {
        Ok(uuid) => uuid,
        Err(_) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Invalid asset identifier"),
                "/assets/manage",
            );
        }
    };

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Database connection error. Please try again."),
                &format!("/assets/manage/{}", asset_uuid),
            );
        }
    };

    use crate::schema::assets::dsl as a;
    use crate::schema::proxy_sessions::dsl as ps;
    use chrono::Utc;

    let asset_lookup: Result<(i32, AssetType), _> = a::assets
        .filter(a::uuid.eq(asset_uuid))
        .filter(a::is_deleted.eq(false))
        .select((a::id, a::asset_type))
        .first(&mut conn)
        .await;
    let (asset_id, asset_type_val): (i32, AssetType) = match asset_lookup {
        Ok(row) => row,
        Err(diesel::result::Error::NotFound) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Asset not found or already deleted"),
                "/assets/manage",
            );
        }
        Err(_) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Failed to delete asset. Please try again."),
                &format!("/assets/manage/{}", asset_uuid),
            );
        }
    };

    // Industrial kill-switch (layer 4 of 4): anti-enumeration on
    // IACS asset delete. Same flash as a missing UUID; the caller
    // cannot distinguish "this UUID does not exist" from "this UUID
    // is IACS and `industrial.enabled = false`".
    if !state.config.industrial.enabled && asset_type_val.is_iacs() {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Asset not found or already deleted"),
            "/assets/manage",
        );
    }

    // An SSH asset that SQL assets still use as their gateway is not
    // deleted from under them: they would be left with a route that
    // leads nowhere. The administrator is told which ones to change
    // first. vauban-access checks the gateway again at each use, so a
    // SQL asset attached between this check and the deletion still
    // opens nothing.
    if asset_type_val == AssetType::Ssh {
        match crate::services::db_route::dependents_of_gateway(&mut conn, asset_id).await {
            Ok(dependents) if !dependents.is_empty() => {
                let message = crate::services::db_route::gateway_in_use_message(&dependents);
                return htmx_or_flash_redirect(
                    &headers,
                    flash.error(&message),
                    &format!("/assets/manage/{}", asset_uuid),
                );
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!(asset_id, error = %e, "asset delete: gateway dependents lookup failed");
                return htmx_or_flash_redirect(
                    &headers,
                    flash.error("Failed to delete asset. Please try again."),
                    &format!("/assets/manage/{}", asset_uuid),
                );
            }
        }
    }

    // In the audit log first, with no connection held meanwhile.
    drop(conn);
    let details = serde_json::json!({"asset": asset_uuid});
    let kind = shared::messages::AuditEventType::AssetDeleted;
    let announced = match Announced::one(&state, kind, details, &auth_user.uuid).await {
        Ok(announced) => announced,
        Err(said) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error(said),
                &format!("/assets/manage/{}", asset_uuid),
            );
        }
    };
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            announced.not_done();
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Database connection error. Please try again."),
                &format!("/assets/manage/{}", asset_uuid),
            );
        }
    };
    let now = Utc::now();
    // Issue #22 — re-stamp `updated_by_id` on soft-delete: the
    // tombstone's audit pair must reflect the operator that
    // performed the deletion, not the original creator. Best-effort: a `None` collapses
    // to the muted em-dash on the `/assets/manage/deleted` page.
    let actor_id =
        crate::services::audit_authors::resolve_actor_id(&mut conn, &auth_user.uuid).await;
    let asset_groups_before =
        match crate::services::mcp_rule_prune::asset_group_ids_of(&mut conn, asset_id).await {
            Ok(groups) => groups,
            Err(e) => {
                tracing::error!(asset_id, error = %e, "asset delete: asset groups lookup failed");
                announced.not_done();
                return htmx_or_flash_redirect(
                    &headers,
                    flash.error("Failed to delete asset. Please try again."),
                    &format!("/assets/manage/{}", asset_uuid),
                );
            }
        };
    let result = diesel::update(
        a::assets
            .filter(a::id.eq(asset_id))
            .filter(a::is_deleted.eq(false)),
    )
    .set((
        a::is_deleted.eq(true),
        a::deleted_at.eq(now),
        a::updated_at.eq(now),
        a::updated_by_id.eq(actor_id),
        a::connection_config.eq(serde_json::json!({})),
    ))
    .execute(&mut conn)
    .await;
    // Given back before the sessions are ended: each cut takes its own.
    drop(conn);
    // Without its answer the deletion may have been made: the row says so,
    // and the log names who asked for it.
    let result = match result {
        Err(e) => {
            let seen = || deletion_seen(&state, asset_id, now);
            let lost = crate::services::mcp_lost_answer::answer_lost(&e);
            match crate::services::mcp_lost_answer::fate("asset deletion", lost, seen).await {
                Fate::Made(()) => Ok(1),
                Fate::NotMade => Err(e),
                Fate::Unknown => {
                    // Dropped, it says nobody knows.
                    drop(announced);
                    crate::services::mcp_recheck::notify_policy_changed(&state, actor_id).await;
                    return htmx_or_flash_redirect(
                        &headers,
                        flash.error(ASSET_CHANGE_UNKNOWN),
                        "/assets/manage",
                    );
                }
            }
        }
        answered => answered,
    };

    match result {
        // Somebody else deleted it since it was read above.
        Ok(0) => {
            announced.not_done();
            htmx_or_flash_redirect(
                &headers,
                flash.error("Asset not found or already deleted"),
                "/assets/manage",
            )
        }
        Ok(_) => {
            announced.done();
            // The tombstone is committed first so no new visit can open on
            // the asset; then every open visit (live or suspended, any
            // protocol) is ended in the database AND in its proxy. A DB flip
            // alone leaves proxy-mcp relaying until the ticket expires.
            if asset_type_val == AssetType::Mcp {
                crate::services::rule_revoke::end_visits_on_asset(
                    &state,
                    asset_id,
                    crate::services::session_termination::REASON_ASSET_DELETED,
                    actor_id,
                )
                .await;
            } else if let Err(e) =
                crate::services::session_termination::terminate_open_sessions_on_asset(
                    &state,
                    asset_id,
                    crate::services::session_termination::REASON_ASSET_DELETED,
                    actor_id,
                )
                .await
            {
                tracing::error!(
                    asset_id,
                    error = %e,
                    "asset delete: could not list open sessions to end; the recheck will retry"
                );
            }

            // SFTP mandates that point at the asset: revoked, so the lists
            // stop offering a secret vauban-access would refuse. The same for
            // the SQL mandates of a SQL asset, with the tunnels they opened.
            let (owned, actor) = (state.clone(), auth_user.uuid.clone());
            crate::services::mcp_persist::done_or_carried_on(
                "revocation of the mandates of a deleted asset",
                move || {
                    let (state, actor) = (owned.clone(), actor.clone());
                    async move {
                        use crate::services::{db_mandate, sftp_mandate};
                        let asset = Some(asset_id);
                        let sftp = sftp_mandate::revoke_for(&state, None, asset, &actor).await;
                        let sql = db_mandate::revoke_for(&state, None, asset, &actor).await;
                        sftp.and(sql).map(|_| ())
                    }
                },
            )
            .await;

            match state.db_pool.get().await {
                Ok(mut conn) => {
                    if let Err(err) = diesel::update(
                        ps::proxy_sessions
                            .filter(ps::asset_id.eq(asset_id))
                            .filter(ps::status.eq("pending")),
                    )
                    .set((ps::status.eq("orphaned"), ps::updated_at.eq(now)))
                    .execute(&mut conn)
                    .await
                    {
                        tracing::error!("Failed to orphan approvals after delete: {}", err);
                    }
                }
                Err(e) => {
                    tracing::error!(asset_id, error = %e, "asset delete: mandates and approvals not cleaned; vauban-access refuses them");
                }
            }

            if asset_type_val == AssetType::Mcp {
                crate::services::mcp_rule_prune::prune_after_change(
                    &state,
                    asset_groups_before,
                    "asset_deleted",
                )
                .await;
            }

            htmx_or_flash_redirect(
                &headers,
                flash.success("Asset deleted successfully"),
                "/assets/manage",
            )
        }
        Err(_) => {
            announced.not_done();
            htmx_or_flash_redirect(
                &headers,
                flash.error("Failed to delete asset. Please try again."),
                &format!("/assets/manage/{}", asset_uuid),
            )
        }
    }
}

/// Whether the asset carries the deletion stamped `now`.
async fn deletion_seen(
    state: &AppState,
    asset: i32,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<crate::services::mcp_lost_answer::Seen<()>, String> {
    use crate::schema::assets::dsl as a;
    use crate::services::mcp_lost_answer::Seen;
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let (gone, at): (bool, Option<chrono::DateTime<chrono::Utc>>) = a::assets
        .filter(a::id.eq(asset))
        .select((a::is_deleted, a::deleted_at))
        .first(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    // PostgreSQL keeps microseconds.
    let own = at.map(|at| at.timestamp_micros()) == Some(now.timestamp_micros());
    Ok(match gone {
        true if own => Seen::Made(()),
        true => Seen::Other,
        false => Seen::Before,
    })
}

#[cfg(test)]
mod tests {
    //! Source-level invariants on this admin-only module.
    //!
    //! Forbidden patterns are built from `format!` so the test cannot
    //! match its own assertion strings (lesson learned from the
    //! recording hydrator test suite, issue #29).

    /// "Forward identity": only `on` turns it on; blank, a non-MCP asset
    /// or a config that is not an object leave what is stored.
    #[test]
    fn forward_identity_answer_is_stored_for_mcp_assets_only() {
        use super::apply_mcp_forward_identity;
        use crate::models::asset::AssetType;
        use serde_json::json;

        let apply = |mut config: serde_json::Value, ty, raw| {
            apply_mcp_forward_identity(&mut config, ty, raw);
            config
        };
        let on = json!({"forward_identity_headers": true});
        let off = json!({"forward_identity_headers": false});

        assert_eq!(apply(json!({}), AssetType::Mcp, Some(" on ")), on);
        assert_eq!(apply(on.clone(), AssetType::Mcp, Some("off")), off);
        assert_eq!(apply(on.clone(), AssetType::Mcp, Some("yes")), off);
        assert_eq!(apply(on.clone(), AssetType::Mcp, Some("  ")), on);
        assert_eq!(apply(on.clone(), AssetType::Mcp, None), on);
        assert_eq!(apply(json!({}), AssetType::Ssh, Some("on")), json!({}));
        assert_eq!(apply(json!(null), AssetType::Mcp, Some("on")), json!(null));
    }

    /// The admin "Manage Assets" zone must NEVER expose a code path
    /// that can open a session. This source-level test enforces the
    /// invariant by string scan; it is complemented by render-snapshot
    /// tests in `tests/web/manage_assets_render_snapshot_test.rs` that
    /// parse the rendered HTML and assert no `<a href>` or `<form>`
    /// targets a connect / request endpoint.
    #[test]
    fn module_source_has_no_session_opening_path() {
        let source = include_str!("manage_assets.rs");

        // Strip the `#[cfg(test)]` block from the body before scanning,
        // so the assertion strings themselves are not matched.
        let body = source
            .split("#[cfg(test)]")
            .next()
            .expect("module always has a non-test prefix");
        let stripped: String = body
            .lines()
            .map(|l| {
                let t = l.trim_start();
                if t.starts_with("//") { "" } else { l }
            })
            .collect::<Vec<_>>()
            .join("\n");

        let forbidden = [
            format!("connect{}rdp", "-"),
            format!("connect{}ssh", "_"),
            format!("/conn{}ect{}", "ect", "\""),
            format!("submit{}access{}request", "_", "_"),
            format!("request{}access", "-"),
            format!("/sessions{}request", "/"),
            format!("request{}session", "_"),
            format!("ws{}://", "s"),
            format!("Web{}Socket", ""),
        ];

        for pat in &forbidden {
            assert!(
                !stripped.contains(pat.as_str()),
                "manage_assets.rs (admin zone) must never reference '{}' \
                 (a session-opening or access-request code path); found \
                 it in the module body. The admin zone is structurally \
                 session-free; move any such code back to the user zone \
                 (handlers/web/assets.rs / handlers/web/ssh.rs / \
                 handlers/web/rdp.rs)",
                pat
            );
        }
    }

    /// Every public handler exported by this module MUST gate on
    /// `perms.assets_manage` in its first 10 lines, regardless of any
    /// router-level middleware. Defence-in-depth.
    #[test]
    fn every_public_handler_gates_on_assets_manage() {
        let source = include_str!("manage_assets.rs");
        let body = source
            .split("#[cfg(test)]")
            .next()
            .expect("module always has a non-test prefix");

        let gate_pattern = format!("perms.assets_{}", "manage");

        let mut cursor = 0usize;
        let needle = "pub async fn ";
        while let Some(pos) = body[cursor..].find(needle) {
            let absolute = cursor + pos;
            // Slice the next ~30 lines (handler signature + first body
            // statements) and look for the gate pattern.
            let slice_end = body[absolute..]
                .lines()
                .take(30)
                .map(|l| l.len() + 1)
                .sum::<usize>();
            let slice = &body[absolute..(absolute + slice_end).min(body.len())];

            // Extract handler name for nicer assertion message.
            let after_needle = &body[absolute + needle.len()..];
            let name: String = after_needle
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();

            assert!(
                slice.contains(gate_pattern.as_str()),
                "admin handler `{name}` must gate on `{gate_pattern}` in its \
                 first ~30 lines (defence-in-depth even if the routing layer \
                 fails); not found in `manage_assets.rs`",
            );

            cursor = absolute + needle.len();
        }
    }

    /// An account is kept as typed for every type but MCP, which has none.
    #[test]
    fn an_mcp_asset_takes_no_submitted_account() {
        use crate::models::asset::AssetType;
        for kind in AssetType::ALL.iter().copied() {
            let kept = (kind != AssetType::Mcp).then_some("deploy");
            assert_eq!(
                super::submitted_account(kind, Some("deploy")),
                kept,
                "{kind}"
            );
            assert_eq!(super::submitted_account(kind, None), None, "{kind}");
        }
    }

    proptest::proptest! {
        /// Whatever is posted, MCP takes nothing and every other type takes
        /// exactly what was posted.
        #[test]
        fn submitted_account_is_all_or_nothing(
            typed in proptest::option::of(".{0,40}"),
            pick in 0usize..crate::models::asset::AssetType::ALL.len(),
        ) {
            use crate::models::asset::AssetType;
            let kind = AssetType::ALL[pick];
            let got = super::submitted_account(kind, typed.as_deref());
            if kind == AssetType::Mcp {
                proptest::prop_assert_eq!(got, None);
            } else {
                proptest::prop_assert_eq!(got, typed.as_deref());
            }
        }
    }

    /// Invariant: create and edit store the account through
    /// `submitted_account`. The form field is read directly only for the
    /// SSH key comment and the SQL role.
    #[test]
    fn the_account_is_stored_through_submitted_account_only() {
        let src = include_str!("manage_assets.rs");
        let prod = src.split("\nmod tests {").next().unwrap_or_default();
        for (name, next) in [
            ("pub async fn create_asset_web(", "\npub async fn "),
            ("pub async fn update_asset_web(", "\npub async fn "),
        ] {
            let body = prod.split(name).nth(1).unwrap_or_default();
            let body = body.split(next).next().unwrap_or_default();
            let body: String = body.split_whitespace().collect();
            assert_eq!(body.matches("submitted_account(").count(), 1, "{name}");
            assert_eq!(
                body.matches("form.ssh_username").count(),
                3,
                "{name}: the SSH key comment, the SQL role and submitted_account"
            );
        }
    }
}
