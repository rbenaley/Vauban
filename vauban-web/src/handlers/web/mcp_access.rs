//! MCP access-rule CRUD (`/sessions/mcp/access`).
//!
//! Same `access_rules` + `access_client` as PAM SSH/RDP. Create writes
//! `allowed_protocols = ["mcp"]`. Update mutates MCP tool columns and
//! common fields only — never strips ssh/rdp/iacs on a mixed rule.

use super::*;
use crate::handlers::web::access_rules::{format_rfc3339_to_display, format_rfc3339_to_local};
use crate::handlers::web::rule_form::{
    draft, refused_by_access, rule_state, rule_texts, validity_from_form,
};
use crate::handlers::web::{load_mcp_group_catalog, load_mcp_tools_for_asset_group};
use crate::services::mcp_discover::GroupCatalogTool;
use crate::services::mcp_rule_audit::RuleChange;
use crate::services::text_limits::grown_too_long;
use crate::templates::assets::access_rule_create::GroupOption;
use crate::templates::mcp::{
    McpAccessCreateTemplate, McpAccessDetailTemplate, McpAccessEditTemplate, McpAccessListTemplate,
    McpAccessMatrixTemplate, McpAccessRuleForm, McpAccessRuleItem, McpMatrixSection, McpMatrixTool,
};
use shared::messages::{
    ASSET_GROUP_KIND_ALL, AccessRuleData, AccessRuleInfo, GroupOption as IpcGroupOption,
};

#[derive(Debug, serde::Deserialize)]
pub struct McpAccessDeleteForm {
    pub csrf_token: String,
}

struct McpAccessFormFields {
    /// The version of the rule the page showed (edit only).
    version: Option<String>,
    csrf_token: String,
    name: String,
    description: Option<String>,
    user_group_id: i32,
    asset_group_id: i32,
    valid_from: Option<String>,
    valid_until: Option<String>,
    require_approval: Option<String>,
    is_active: Option<String>,
    priority: Option<String>,
    /// One mode per tool (`mcp_tool_mode[echo]=hitl`). Last value wins.
    mcp_tool_modes: Vec<(String, String)>,
    mcp_drift_iam: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum McpToolMode {
    Off,
    Allow,
    Hitl,
    RequirePlan,
}

fn parse_mcp_tool_mode(raw: &str) -> McpToolMode {
    match raw.trim() {
        "allow" => McpToolMode::Allow,
        "hitl" => McpToolMode::Hitl,
        "require_plan" => McpToolMode::RequirePlan,
        _ => McpToolMode::Off,
    }
}

fn parse_mcp_tool_mode_key(key: &str) -> Option<&str> {
    key.strip_prefix("mcp_tool_mode[")
        .and_then(|rest| rest.strip_suffix(']'))
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

fn parse_mcp_access_form(bytes: &[u8]) -> McpAccessFormFields {
    let mut f = McpAccessFormFields {
        version: None,
        csrf_token: String::new(),
        name: String::new(),
        description: None,
        user_group_id: 0,
        asset_group_id: 0,
        valid_from: None,
        valid_until: None,
        require_approval: None,
        is_active: None,
        priority: None,
        mcp_tool_modes: Vec::new(),
        mcp_drift_iam: String::new(),
    };
    for (key, value) in url::form_urlencoded::parse(bytes) {
        let v = value.into_owned();
        match key.as_ref() {
            "csrf_token" => f.csrf_token = v,
            "version" => f.version = Some(v),
            "name" => f.name = v,
            "description" => f.description = Some(v),
            "user_group_id" => f.user_group_id = v.parse().unwrap_or(0),
            "asset_group_id" => f.asset_group_id = v.parse().unwrap_or(0),
            "valid_from" => f.valid_from = Some(v),
            "valid_until" => f.valid_until = Some(v),
            "require_approval" => f.require_approval = Some(v),
            "is_active" => f.is_active = Some(v),
            "priority" => f.priority = Some(v),
            "mcp_drift_iam" => f.mcp_drift_iam = v,
            other => {
                if let Some(tool) = parse_mcp_tool_mode_key(other) {
                    f.mcp_tool_modes.push((tool.to_string(), v));
                }
            }
        }
    }
    f
}

/// Missing / blank → `suspend_group`. Unknown token → HTTP 400.
fn mcp_drift_iam_from_form(raw: &str) -> Result<String, &'static str> {
    match shared::mcp_drift_iam::parse_mcp_drift_iam(raw) {
        Ok(v) => Ok(v.as_str().to_string()),
        Err(_) => Err("Invalid mcp_drift_iam"),
    }
}

fn unique_tools(tools: &[String]) -> Option<Vec<String>> {
    let mut out: Vec<String> = tools
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    if out.is_empty() {
        return None;
    }
    out.sort();
    out.dedup();
    Some(out)
}

/// Drop names that are not catalogue-approved for the asset group.
/// vauban-access refuses the whole write otherwise.
fn keep_approved_names(
    names: Option<Vec<String>>,
    approved: &std::collections::HashSet<String>,
) -> Option<Vec<String>> {
    names.map(|v| v.into_iter().filter(|n| approved.contains(n)).collect())
}

fn is_tools_refusal(msg: &str) -> bool {
    msg.starts_with(shared::mcp_policy::RULE_TOOLS_NOT_APPROVED)
}

fn flatten_rule_names(lists: &[Option<&[String]>]) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    for v in lists.iter().copied().flatten() {
        for n in v {
            let t = n.trim();
            if !t.is_empty() {
                names.insert(t.to_string());
            }
        }
    }
    names.into_iter().collect()
}

/// Approved names the form did not post keep their stored mode (no silent
/// wipe). Names no longer approved are dropped.
fn with_unposted_modes(
    form_modes: &[(String, String)],
    before_allow: Option<&[String]>,
    before_hitl: Option<&[String]>,
    before_plan: Option<&[String]>,
    approved: &std::collections::HashSet<String>,
) -> Vec<(String, String)> {
    let mut out = form_modes.to_vec();
    let posted: std::collections::HashSet<String> = form_modes
        .iter()
        .map(|(n, _)| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    let restrict = before_allow.is_some();
    let allowed_set: std::collections::HashSet<&str> = before_allow
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    let hitl_set: std::collections::HashSet<&str> = before_hitl
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    let plan_set: std::collections::HashSet<&str> = before_plan
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    for name in flatten_rule_names(&[before_allow, before_hitl, before_plan]) {
        if posted.contains(&name) {
            continue;
        }
        if !approved.contains(&name) {
            continue;
        }
        out.push((
            name.clone(),
            matrix_mode(&name, restrict, &allowed_set, &hitl_set, &plan_set).to_string(),
        ));
    }
    out
}

/// The tools a rule on this asset group may name. A catalogue that cannot
/// be read is an error, not an empty one: the rule would be saved without
/// its tools, and its visits cut.
async fn approved_names_for_group(
    state: &AppState,
    asset_group_id: i32,
) -> Result<std::collections::HashSet<String>, String> {
    let read = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        load_mcp_tools_for_asset_group(&mut conn, asset_group_id)
            .await
            .map_err(|e| e.to_string())
    };
    let tools = read.await.map_err(|error| {
        tracing::error!(error, "approved MCP tools unreadable, rule not saved");
        "The approved tools could not be read. Nothing was saved, try again.".to_string()
    })?;
    Ok(tools.into_iter().map(|t| t.name).collect())
}

/// `Some` when the refusal is a rule already on these two groups.
fn pair_taken(msg: &str) -> Option<&'static str> {
    crate::services::mcp_rule_audit::is_pair_taken(msg)
        .then_some("A rule for this user group / asset group combination already exists")
}

/// Derive the three SQL columns from one select per tool.
/// All Off = unrestricted (`None` allow-list). HITL / Require plan
/// are written onto the allow-list (`-32001` is before those gates).
/// Require plan is stored in `mcp_require_plan_tools` only (HITL is
/// implied at the proxy).
type McpToolColumns = (
    Option<Vec<String>>,
    Option<Vec<String>>,
    Option<Vec<String>>,
);

fn columns_from_modes(modes: &[(String, String)]) -> McpToolColumns {
    let mut last: std::collections::BTreeMap<String, McpToolMode> =
        std::collections::BTreeMap::new();
    for (name, raw) in modes {
        let n = name.trim();
        if n.is_empty() {
            continue;
        }
        last.insert(n.to_string(), parse_mcp_tool_mode(raw));
    }
    let mut allow = Vec::new();
    let mut hitl = Vec::new();
    let mut plan = Vec::new();
    for (name, mode) in last {
        match mode {
            McpToolMode::Off => {}
            McpToolMode::Allow => allow.push(name),
            McpToolMode::Hitl => {
                allow.push(name.clone());
                hitl.push(name);
            }
            McpToolMode::RequirePlan => {
                allow.push(name.clone());
                plan.push(name);
            }
        }
    }
    // All Off is stored as an empty allow-list, never NULL.
    (Some(allow), unique_tools(&hitl), unique_tools(&plan))
}

/// Plan > HITL > Allow > Off. Unrestricted rules (`allowed` is None)
/// render every tool Off unless a gate column still lists it (legacy).
fn matrix_mode(
    name: &str,
    restrict: bool,
    allowed: &std::collections::HashSet<&str>,
    hitl: &std::collections::HashSet<&str>,
    plan: &std::collections::HashSet<&str>,
) -> &'static str {
    if plan.contains(name) {
        "require_plan"
    } else if hitl.contains(name) {
        "hitl"
    } else if restrict && allowed.contains(name) {
        "allow"
    } else {
        "off"
    }
}

fn allows_mcp(protocols: &[String]) -> bool {
    protocols.iter().any(|p| p == "mcp")
}

fn is_mixed(protocols: &[String]) -> bool {
    protocols.iter().any(|p| p != "mcp")
}

fn other_protocols_label(protocols: &[String]) -> String {
    let mut v: Vec<&str> = protocols
        .iter()
        .filter(|p| p.as_str() != "mcp")
        .map(|p| p.as_str())
        .collect();
    v.sort();
    v.join(", ")
}

#[cfg(test)]
fn tools_label(tools: Option<&[String]>, empty: &str) -> String {
    match tools {
        None => empty.to_string(),
        Some([]) => "(empty)".to_string(),
        Some(list) => list.join(", "),
    }
}

fn map_groups(opts: Vec<IpcGroupOption>) -> Vec<GroupOption> {
    let mut mapped: Vec<GroupOption> = opts
        .into_iter()
        .map(|g| {
            let is_virtual = g.kind == ASSET_GROUP_KIND_ALL;
            GroupOption {
                id: g.id,
                name: g.name,
                is_virtual,
                virtual_asset_count: None,
            }
        })
        .collect();
    mapped.sort_by(|a, b| match (a.is_virtual, b.is_virtual) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });
    mapped
}

async fn load_groups(state: &AppState) -> Result<(Vec<GroupOption>, Vec<GroupOption>), AppError> {
    let (user_groups, asset_groups) = state.access_client.get_group_options_with_virtual().await?;
    Ok((map_groups(user_groups), map_groups(asset_groups)))
}

const SHARED_HEADING: &str = "Same name on several assets";
const SHARED_HINT: &str = "One mode applies to every asset that exposes this name. A session only offers the tool if the opened asset has it.";

/// Matrix rows come from the approved group catalogue only: a name stored
/// on the rule but not approved is never shown (vauban-access prunes it).
fn sections_from_group_catalog(
    catalog: Vec<GroupCatalogTool>,
    allowed: Option<&[String]>,
    hitl: Option<&[String]>,
    plan: Option<&[String]>,
) -> Vec<McpMatrixSection> {
    let allowed_set: std::collections::HashSet<&str> =
        allowed.unwrap_or(&[]).iter().map(String::as_str).collect();
    let hitl_set: std::collections::HashSet<&str> =
        hitl.unwrap_or(&[]).iter().map(String::as_str).collect();
    let plan_set: std::collections::HashSet<&str> =
        plan.unwrap_or(&[]).iter().map(String::as_str).collect();
    let restrict = allowed.is_some();

    let mut shared = Vec::new();
    let mut by_asset: std::collections::BTreeMap<String, Vec<McpMatrixTool>> =
        std::collections::BTreeMap::new();
    for t in catalog {
        let mode = matrix_mode(
            t.name.as_str(),
            restrict,
            &allowed_set,
            &hitl_set,
            &plan_set,
        )
        .to_string();
        let shared_name = t.asset_names.len() > 1;
        let asset_label = t.asset_names.join(" · ");
        let tool = McpMatrixTool {
            name: t.name,
            description: shared::mcp_args_view::visible(&t.description),
            mode,
            asset_label,
            shared: shared_name,
            descriptions_diverge: t.descriptions_diverge,
        };
        if shared_name {
            shared.push(tool);
        } else {
            let heading = t.asset_names[..]
                .first()
                .cloned()
                .unwrap_or_else(|| "Unnamed asset".into());
            by_asset.entry(heading).or_default().push(tool);
        }
    }

    let mut sections = Vec::new();
    if !shared.is_empty() {
        sections.push(McpMatrixSection {
            heading: SHARED_HEADING.into(),
            hint: SHARED_HINT.into(),
            badge_label: String::new(),
            tools: shared,
        });
    }
    for (heading, tools) in by_asset {
        sections.push(McpMatrixSection {
            heading,
            hint: String::new(),
            badge_label: "MCP".into(),
            tools,
        });
    }
    sections
}

/// The matrix of a group, or `None` when its tools cannot be read: the page
/// then says so, never that there is no tool.
async fn matrix_sections(
    state: &AppState,
    asset_group_id: i32,
    allowed: Option<&[String]>,
    hitl: Option<&[String]>,
    plan: Option<&[String]>,
) -> Option<Vec<McpMatrixSection>> {
    let read = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        load_mcp_group_catalog(&mut conn, asset_group_id)
            .await
            .map_err(|e| e.to_string())
    };
    match read.await {
        Ok(catalog) => Some(sections_from_group_catalog(catalog, allowed, hitl, plan)),
        Err(error) => {
            tracing::error!(asset_group_id, error, "MCP tool matrix not read");
            None
        }
    }
}

/// Counts **modes**, not SQL array lengths. HITL / Require plan names
/// also live in `mcp_allowed_tools` so they must not inflate Allow.
fn tools_summary_from_columns(
    allowed: Option<&[String]>,
    hitl: Option<&[String]>,
    plan: Option<&[String]>,
) -> String {
    let hitl_set: std::collections::HashSet<&str> =
        hitl.unwrap_or(&[]).iter().map(String::as_str).collect();
    let plan_set: std::collections::HashSet<&str> =
        plan.unwrap_or(&[]).iter().map(String::as_str).collect();
    let allow_part = match allowed {
        None => "grants nothing".to_string(),
        Some(v) => {
            let n = v
                .iter()
                .filter(|n| {
                    let s = n.as_str();
                    !hitl_set.contains(s) && !plan_set.contains(s)
                })
                .count();
            format!("allow {n}")
        }
    };
    format!(
        "{allow_part} · HITL {} · plan {}",
        hitl_set.len(),
        plan_set.len()
    )
}

fn rule_item(info: &AccessRuleInfo) -> McpAccessRuleItem {
    McpAccessRuleItem {
        uuid: info.uuid.clone(),
        name: info.name.clone(),
        user_group_name: info.user_group_name.clone(),
        asset_group_name: info.asset_group_name.clone(),
        state: rule_state(
            info.is_active,
            info.valid_from.as_deref(),
            info.valid_until.as_deref(),
        ),
        require_approval: info.require_approval,
        tools_summary: tools_summary_from_columns(
            info.mcp_allowed_tools.as_deref(),
            info.mcp_hitl_tools.as_deref(),
            info.mcp_require_plan_tools.as_deref(),
        ),
        mixed: is_mixed(&info.allowed_protocols),
    }
}

fn csrf_ok(state: &AppState, jar: &CookieJar, token: &str) -> bool {
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        token,
    )
}

pub async fn mcp_access_list(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
) -> Response {
    let flash = incoming_flash.flash();
    if !perms.access_rules_read {
        return flash_redirect(
            flash.error("You need access_rules:read to view MCP access rules"),
            "/sessions/mcp",
        );
    }
    // The review page sends who cannot supervise back here.
    let back = if perms.sessions_supervise {
        "/sessions/mcp"
    } else {
        "/sessions"
    };
    let infos = match state.access_client.list_access_rules().await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "MCP access list failed");
            return flash_redirect(flash.error("Failed to load MCP access rules"), back);
        }
    };
    let mut rules: Vec<McpAccessRuleItem> = infos
        .iter()
        .filter(|r| allows_mcp(&r.allowed_protocols))
        .map(rule_item)
        .collect();
    rules.sort_by_key(|a| a.name.to_lowercase());

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("MCP access rules".into(), user.clone(), browser_tz.0)
        .with_current_path("/sessions/mcp/access")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let template = McpAccessListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        mcp_nav: "access".into(),
        mcp_can_supervise: perms.sessions_supervise,
        rules,
    };
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "MCP access list render failed");
            flash_redirect(flash.error("Failed to render MCP access rules"), back)
        }
    }
}

/// What was typed, when a refused form comes back.
fn typed_again(query: Option<&str>) -> Option<McpAccessFormFields> {
    let query = query.filter(|q| q.starts_with("draft=1"))?;
    Some(parse_mcp_access_form(query.as_bytes()))
}

impl McpAccessFormFields {
    /// What was typed, over the fields of `page` a form does not send.
    fn shown_over(self, page: McpAccessRuleForm) -> McpAccessRuleForm {
        McpAccessRuleForm {
            name: self.name,
            description: self.description.unwrap_or_default(),
            user_group_id: self.user_group_id.to_string(),
            asset_group_id: self.asset_group_id.to_string(),
            valid_from: self.valid_from.unwrap_or_default(),
            valid_until: self.valid_until.unwrap_or_default(),
            require_approval: self.require_approval.is_some(),
            is_active: self.is_active.is_some(),
            priority: self.priority.unwrap_or_default(),
            mcp_drift_iam: self.mcp_drift_iam,
            ..page
        }
    }
}

pub async fn mcp_access_create_form(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response {
    let flash = incoming_flash.flash();
    if !perms.access_rules_write {
        return flash_redirect(
            flash.error("You need access_rules:write to create MCP access rules"),
            "/sessions/mcp/access",
        );
    }
    let (user_groups, asset_groups) = match load_groups(&state).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "MCP access groups failed");
            return flash_redirect(flash.error("Failed to load groups"), "/sessions/mcp/access");
        }
    };
    let typed = typed_again(query.as_deref());
    let asset_group_id = typed
        .as_ref()
        .map(|t| t.asset_group_id)
        .or_else(|| asset_groups[..].first().map(|g| g.id))
        .unwrap_or(0);
    let (allow, hitl, plan) = typed
        .as_ref()
        .filter(|t| !t.mcp_tool_modes.is_empty())
        .map(|t| columns_from_modes(&t.mcp_tool_modes))
        .unwrap_or_default();
    let sections = matrix_sections(
        &state,
        asset_group_id,
        allow.as_deref(),
        hitl.as_deref(),
        plan.as_deref(),
    )
    .await;

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("New MCP access rule".into(), user.clone(), browser_tz.0)
        .with_current_path("/sessions/mcp/access")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let template = McpAccessCreateTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        mcp_nav: "access".into(),
        mcp_can_supervise: perms.sessions_supervise,
        form: typed.map_or_else(
            || McpAccessRuleForm {
                is_active: true,
                priority: "0".into(),
                ..Default::default()
            },
            |typed| typed.shown_over(McpAccessRuleForm::default()),
        ),
        user_groups,
        asset_groups,
        tools_unreadable: sections.is_none(),
        sections: sections.unwrap_or_default(),
    };
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "MCP access create render failed");
            flash_redirect(flash.error("Failed to render form"), "/sessions/mcp/access")
        }
    }
}

#[derive(Debug, serde::Deserialize)]
pub struct McpAccessMatrixQuery {
    pub asset_group_id: Option<String>,
    /// Edited rule: its stored modes prefill the matrix.
    pub rule: Option<String>,
}

/// GET `/sessions/mcp/access/matrix`: the tool matrix of one asset group,
/// swapped into the create / edit form when the asset group changes.
pub async fn mcp_access_matrix(
    State(state): State<AppState>,
    perms: crate::auth::PermissionContext,
    axum::extract::Query(q): axum::extract::Query<McpAccessMatrixQuery>,
) -> Response {
    if !perms.access_rules_write {
        return (
            axum::http::StatusCode::FORBIDDEN,
            "You need access_rules:write to edit MCP access rules",
        )
            .into_response();
    }
    let asset_group_id = q
        .asset_group_id
        .as_deref()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let rule = match q.rule.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(uuid) => load_mcp_rule(&state, uuid).await.map(Some),
        None => Ok(None),
    };
    // A rule that cannot be read is not a rule that names no tool.
    let sections = match rule {
        Ok(rule) => {
            let of = |pick: fn(&AccessRuleInfo) -> Option<&[String]>| rule.as_ref().and_then(pick);
            matrix_sections(
                &state,
                asset_group_id,
                of(|r| r.mcp_allowed_tools.as_deref()),
                of(|r| r.mcp_hitl_tools.as_deref()),
                of(|r| r.mcp_require_plan_tools.as_deref()),
            )
            .await
        }
        Err(e) => {
            tracing::error!(error = %e, "MCP tool matrix: rule not read");
            None
        }
    };
    let page = McpAccessMatrixTemplate {
        tools_unreadable: sections.is_none(),
        sections: sections.unwrap_or_default(),
    };
    match page.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "MCP access matrix render failed");
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to render the tool matrix",
            )
                .into_response()
        }
    }
}

pub async fn create_mcp_access_rule_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    browser_tz: BrowserTz,
    body: axum::body::Bytes,
) -> Response {
    let flash = incoming_flash.flash();
    let form = parse_mcp_access_form(&body);
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return flash_redirect(
            flash.error("Invalid CSRF token"),
            "/sessions/mcp/access/new",
        );
    }
    if !perms.access_rules_write {
        return flash_redirect(
            flash.error("You need access_rules:write to create MCP access rules"),
            "/sessions/mcp/access",
        );
    }
    let new_url = draft("/sessions/mcp/access/new", &body);
    if let Some(refusal) = rule_name_refusal(&form.name) {
        return flash_redirect(flash.error(refusal), &new_url);
    }
    let mcp_drift_iam = match mcp_drift_iam_from_form(&form.mcp_drift_iam) {
        Ok(v) => v,
        Err(msg) => return (axum::http::StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let (valid_from, valid_until) =
        match validity_from_form(&form.valid_from, &form.valid_until, browser_tz.0) {
            Ok(v) => v,
            Err(msg) => return flash_redirect(flash.error(msg), &new_url),
        };
    let approved = match approved_names_for_group(&state, form.asset_group_id).await {
        Ok(v) => v,
        Err(msg) => return flash_redirect(flash.error(msg), &new_url),
    };
    let (mcp_allowed_tools, mcp_hitl_tools, mcp_require_plan_tools) = {
        let (a, h, p) = columns_from_modes(&form.mcp_tool_modes);
        (
            keep_approved_names(a, &approved),
            keep_approved_names(h, &approved).filter(|v| !v.is_empty()),
            keep_approved_names(p, &approved).filter(|v| !v.is_empty()),
        )
    };
    let data = AccessRuleData {
        name: sanitize(form.name.trim()),
        description: sanitize_opt(form.description.filter(|s| !s.trim().is_empty())),
        user_group_id: form.user_group_id,
        asset_group_id: form.asset_group_id,
        allowed_protocols: vec!["mcp".into()],
        valid_from,
        valid_until,
        require_mfa: false,
        require_approval: form.require_approval.is_some(),
        max_session_duration: None,
        is_active: form.is_active.is_some(),
        priority: form
            .priority
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        mcp_allowed_tools,
        mcp_hitl_tools,
        mcp_require_plan_tools,
        mcp_drift_iam,
    };
    if let Some(refusal) = rule_description_refusal(data.description.as_deref(), None) {
        return flash_redirect(flash.error(refusal), &new_url);
    }
    let change = RuleChange::creation(&data, &auth_user.uuid);
    if let Err(said) = change.announce(&state).await {
        return flash_redirect(flash.error(said), &new_url);
    }
    match state
        .access_client
        .create_access_rule(data.clone(), Some(auth_user.uuid.clone()))
        .await
    {
        Ok(info) => {
            audit_whole_rule(
                &state,
                shared::messages::AuditEventType::AccessRuleCreated,
                &info.uuid,
                &data,
                &auth_user.uuid,
            );
            crate::services::rule_revoke::revoke_sessions_for_rule_change(
                &state,
                &info.name,
                &[crate::services::rule_revoke::RuleCohort {
                    user_group_id: info.user_group_id,
                    asset_group_id: info.asset_group_id,
                }],
                crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
            )
            .await;
            flash_redirect(
                flash.success(format!("MCP access rule '{}' created", info.name)),
                &format!("/sessions/mcp/access/{}", info.uuid),
            )
        }
        Err(AppError::Ipc(ref msg)) if is_tools_refusal(msg) => {
            change.not_written(&state).await;
            flash_redirect(flash.error(msg.clone()), &new_url)
        }
        Err(e) => {
            tracing::error!(error = %e, "MCP access create failed");
            let made = change.failed_rule(&state, &e, &auth_user.uuid).await;
            let said = refused_by_access(&e).unwrap_or_else(|| {
                failed_change_sentence(&e, made, "Failed to create MCP access rule")
            });
            flash_redirect(flash.error(said), &new_url)
        }
    }
}

/// The longest description of an MCP rule. Longer, the rule would not fit in
/// a message: no list could show it, and no page could open or delete it.
pub const RULE_DESCRIPTION_MAX: usize = crate::services::text_limits::DESCRIPTION_MAX;

/// Why a description is refused; the one the rule `held` already is not.
pub fn rule_description_refusal(description: Option<&str>, held: Option<&str>) -> Option<String> {
    grown_too_long("Description", description, held, RULE_DESCRIPTION_MAX)
}

/// What the administrator reads of a change of a rule that ended with
/// `error`: `failed`, unless it may have been made all the same.
fn failed_change_sentence(
    error: &AppError,
    maybe_made: bool,
    failed: &'static str,
) -> &'static str {
    if maybe_made {
        RULE_CHANGE_UNKNOWN
    } else {
        pair_taken(&error.to_string()).unwrap_or(failed)
    }
}

/// Shown when vauban-access did not say whether a change of a rule was made.
pub const RULE_CHANGE_UNKNOWN: &str = "The answer was lost: this change may have been saved. Look at the MCP access rules before you try again.";

/// Longest name of a rule, in characters: what its column holds.
pub const RULE_NAME_MAX: usize = crate::services::text_limits::NAME_MAX;

/// Why the name of a rule is refused, before anything is announced.
pub fn rule_name_refusal(name: &str) -> Option<String> {
    rule_texts(name, None, None).err()
}

/// The audit line of an MCP rule just created: what it grants.
fn audit_whole_rule(
    state: &AppState,
    event_type: shared::messages::AuditEventType,
    rule_uuid: &str,
    data: &AccessRuleData,
    actor_uuid: &str,
) {
    crate::services::emit_audit(
        state,
        crate::ipc::AuditEvent::new(
            event_type,
            crate::services::mcp_attribute_diff::mcp_rule_whole_details(rule_uuid, data),
        )
        .user(actor_uuid.to_string()),
    );
}

/// Shown when the rule changed since the edit page was read.
pub const RULE_CHANGED_MESSAGE: &str = "This rule was changed since the page was loaded. Nothing was saved: check it as it is now and make the change again.";

async fn load_mcp_rule(state: &AppState, uuid_str: &str) -> Result<AccessRuleInfo, String> {
    let info = state
        .access_client
        .get_access_rule(uuid_str)
        .await
        .map_err(|e| {
            if crate::services::mcp_rule_audit::is_not_found(&e) {
                return "Access rule not found".to_string();
            }
            tracing::error!(error = %e, "MCP access rule not read");
            "The rule could not be read: nothing was changed, try again".to_string()
        })?;
    if !allows_mcp(&info.allowed_protocols) {
        return Err("Not an MCP access rule".to_string());
    }
    Ok(info)
}

pub async fn mcp_access_detail(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
) -> Response {
    let flash = incoming_flash.flash();
    if !perms.access_rules_read {
        return flash_redirect(
            flash.error("You need access_rules:read to view MCP access rules"),
            "/sessions/mcp",
        );
    }
    let info = match load_mcp_rule(&state, &uuid_str).await {
        Ok(v) => v,
        Err(msg) => return flash_redirect(flash.error(msg), "/sessions/mcp/access"),
    };
    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new(info.name.clone(), user.clone(), browser_tz.0)
        .with_current_path("/sessions/mcp/access")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let sections = matrix_sections(
        &state,
        info.asset_group_id,
        info.mcp_allowed_tools.as_deref(),
        info.mcp_hitl_tools.as_deref(),
        info.mcp_require_plan_tools.as_deref(),
    )
    .await;
    let template = McpAccessDetailTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        mcp_nav: "access".into(),
        mcp_can_supervise: perms.sessions_supervise,
        uuid: info.uuid,
        name: info.name,
        description: info.description,
        user_group_name: info.user_group_name,
        asset_group_name: info.asset_group_name,
        state: rule_state(
            info.is_active,
            info.valid_from.as_deref(),
            info.valid_until.as_deref(),
        ),
        priority: info.priority,
        valid_from: format_rfc3339_to_display(&info.valid_from, browser_tz.0),
        valid_until: format_rfc3339_to_display(&info.valid_until, browser_tz.0),
        require_approval: info.require_approval,
        mixed: is_mixed(&info.allowed_protocols),
        other_protocols_label: other_protocols_label(&info.allowed_protocols),
        tools_unreadable: sections.is_none(),
        sections: sections.unwrap_or_default(),
        mcp_drift_iam: info.mcp_drift_iam.clone(),
        mcp_drift_iam_label: shared::mcp_drift_iam::McpDriftIam::parse_or_default(
            &info.mcp_drift_iam,
        )
        .label()
        .to_string(),
    };
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "MCP access detail render failed");
            flash_redirect(flash.error("Failed to render rule"), "/sessions/mcp/access")
        }
    }
}

pub async fn mcp_access_edit_form(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response {
    let flash = incoming_flash.flash();
    if !perms.access_rules_write {
        return flash_redirect(
            flash.error("You need access_rules:write to edit MCP access rules"),
            "/sessions/mcp/access",
        );
    }
    let info = match load_mcp_rule(&state, &uuid_str).await {
        Ok(v) => v,
        Err(msg) => return flash_redirect(flash.error(msg), "/sessions/mcp/access"),
    };
    let (user_groups, asset_groups) = match load_groups(&state).await {
        Ok(v) => v,
        Err(_) => {
            return flash_redirect(flash.error("Failed to load groups"), "/sessions/mcp/access");
        }
    };
    let typed = typed_again(query.as_deref());
    let shown_group = typed
        .as_ref()
        .map_or(info.asset_group_id, |t| t.asset_group_id);
    let (allow, hitl, plan) = typed
        .as_ref()
        .filter(|t| !t.mcp_tool_modes.is_empty())
        .map(|t| columns_from_modes(&t.mcp_tool_modes))
        .unwrap_or_else(|| {
            (
                info.mcp_allowed_tools.clone(),
                info.mcp_hitl_tools.clone(),
                info.mcp_require_plan_tools.clone(),
            )
        });
    let sections = matrix_sections(
        &state,
        shown_group,
        allow.as_deref(),
        hitl.as_deref(),
        plan.as_deref(),
    )
    .await;
    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new(format!("Edit {}", info.name), user.clone(), browser_tz.0)
        .with_current_path("/sessions/mcp/access")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let uuid = info.uuid.clone();
    let stored = McpAccessRuleForm {
        name: info.name,
        description: info.description.unwrap_or_default(),
        user_group_id: info.user_group_id.to_string(),
        asset_group_id: info.asset_group_id.to_string(),
        valid_from: format_rfc3339_to_local(&info.valid_from, browser_tz.0),
        valid_until: format_rfc3339_to_local(&info.valid_until, browser_tz.0),
        require_approval: info.require_approval,
        is_active: info.is_active,
        priority: info.priority.to_string(),
        mcp_drift_iam: shared::mcp_drift_iam::normalize_mcp_drift_iam(&info.mcp_drift_iam),
        rule_uuid: uuid_str.clone(),
        other_protocols: other_protocols_label(&info.allowed_protocols),
        version: info.updated_at,
    };
    let form = match typed {
        Some(typed) => typed.shown_over(stored),
        None => stored,
    };
    let template = McpAccessEditTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        mcp_nav: "access".into(),
        mcp_can_supervise: perms.sessions_supervise,
        uuid,
        form,
        user_groups,
        asset_groups,
        tools_unreadable: sections.is_none(),
        sections: sections.unwrap_or_default(),
    };
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "MCP access edit render failed");
            flash_redirect(flash.error("Failed to render form"), "/sessions/mcp/access")
        }
    }
}

#[allow(clippy::too_many_arguments)] // axum extractors, not a data clump
pub async fn update_mcp_access_rule_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let flash = incoming_flash.flash();
    let edit_url = format!("/sessions/mcp/access/{uuid_str}/edit");
    let form = parse_mcp_access_form(&body);
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return flash_redirect(flash.error("Invalid CSRF token"), &edit_url);
    }
    if !perms.access_rules_write {
        return flash_redirect(
            flash.error("You need access_rules:write to edit MCP access rules"),
            "/sessions/mcp/access",
        );
    }
    let before = match load_mcp_rule(&state, &uuid_str).await {
        Ok(v) => v,
        Err(msg) => return flash_redirect(flash.error(msg), "/sessions/mcp/access"),
    };
    // Saved over another version than the one it shows, the page would put
    // back what somebody changed since: a tool taken away, a group.
    if form
        .version
        .as_deref()
        .is_some_and(|v| v != before.updated_at)
    {
        return flash_redirect(flash.error(RULE_CHANGED_MESSAGE), &edit_url);
    }
    let typed_url = draft(&edit_url, &body);
    if let Some(refusal) = rule_name_refusal(&form.name) {
        return flash_redirect(flash.error(refusal), &typed_url);
    }
    let mcp_drift_iam = match mcp_drift_iam_from_form(&form.mcp_drift_iam) {
        Ok(v) => v,
        Err(msg) => return (axum::http::StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let (valid_from, valid_until) =
        match validity_from_form(&form.valid_from, &form.valid_until, browser_tz.0) {
            Ok(v) => v,
            Err(msg) => return flash_redirect(flash.error(msg), &typed_url),
        };
    let approved = match approved_names_for_group(&state, form.asset_group_id).await {
        Ok(v) => v,
        Err(msg) => return flash_redirect(flash.error(msg), &typed_url),
    };
    let (mcp_allowed_tools, mcp_hitl_tools, mcp_require_plan_tools) = {
        let modes = with_unposted_modes(
            &form.mcp_tool_modes,
            before.mcp_allowed_tools.as_deref(),
            before.mcp_hitl_tools.as_deref(),
            before.mcp_require_plan_tools.as_deref(),
            &approved,
        );
        let (a, h, p) = columns_from_modes(&modes);
        (
            keep_approved_names(a, &approved),
            keep_approved_names(h, &approved).filter(|v| !v.is_empty()),
            keep_approved_names(p, &approved).filter(|v| !v.is_empty()),
        )
    };
    let data = AccessRuleData {
        name: sanitize(form.name.trim()),
        description: sanitize_opt(form.description.filter(|s| !s.trim().is_empty())),
        user_group_id: form.user_group_id,
        asset_group_id: form.asset_group_id,
        allowed_protocols: before.allowed_protocols.clone(),
        valid_from,
        valid_until,
        require_mfa: before.require_mfa,
        require_approval: form.require_approval.is_some(),
        max_session_duration: before.max_session_duration,
        is_active: form.is_active.is_some(),
        priority: form
            .priority
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(before.priority),
        mcp_allowed_tools,
        mcp_hitl_tools,
        mcp_require_plan_tools,
        mcp_drift_iam,
    };
    let held = before.description.as_deref();
    if let Some(refusal) = rule_description_refusal(data.description.as_deref(), held) {
        return flash_redirect(flash.error(refusal), &typed_url);
    }
    let change = RuleChange::edit(&before, &data, &auth_user.uuid);
    if let Err(said) = change.announce(&state).await {
        return flash_redirect(flash.error(said), &typed_url);
    }
    match state
        .access_client
        .update_access_rule(
            &uuid_str,
            data.clone(),
            Some(auth_user.uuid.clone()),
            Some(before.updated_at.clone()),
        )
        .await
    {
        Ok(_) => {
            let mut cohorts = vec![crate::services::rule_revoke::RuleCohort {
                user_group_id: before.user_group_id,
                asset_group_id: before.asset_group_id,
            }];
            if data.user_group_id != before.user_group_id
                || data.asset_group_id != before.asset_group_id
            {
                cohorts.push(crate::services::rule_revoke::RuleCohort {
                    user_group_id: data.user_group_id,
                    asset_group_id: data.asset_group_id,
                });
            }
            crate::services::rule_revoke::revoke_sessions_for_rule_change(
                &state,
                &data.name,
                &cohorts,
                crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
            )
            .await;
            // SSH, RDP and the others the rule grants end now too, not at the
            // next periodic check.
            if is_mixed(&before.allowed_protocols) {
                crate::services::mcp_recheck::notify_policy_changed(
                    &state,
                    crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
                )
                .await;
            }
            flash_redirect(
                flash.success(format!("MCP access rule '{}' updated", data.name)),
                &format!("/sessions/mcp/access/{uuid_str}"),
            )
        }
        Err(AppError::Conflict(_)) => {
            change.not_written(&state).await;
            flash_redirect(flash.error(RULE_CHANGED_MESSAGE), &edit_url)
        }
        Err(AppError::Ipc(ref msg)) if is_tools_refusal(msg) => {
            change.not_written(&state).await;
            flash_redirect(flash.error(msg.clone()), &typed_url)
        }
        Err(e) => {
            tracing::error!(error = %e, "MCP access update failed");
            let made = change.failed_rule(&state, &e, &auth_user.uuid).await;
            let said = refused_by_access(&e).unwrap_or_else(|| {
                failed_change_sentence(&e, made, "Failed to update MCP access rule")
            });
            flash_redirect(flash.error(said), &typed_url)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn delete_mcp_access_rule_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<McpAccessDeleteForm>,
) -> Response {
    let flash = incoming_flash.flash();
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Invalid CSRF token"),
            &format!("/sessions/mcp/access/{uuid_str}"),
        );
    }
    if !perms.access_rules_write {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("You need access_rules:write to delete MCP access rules"),
            "/sessions/mcp/access",
        );
    }
    let previous = match load_mcp_rule(&state, &uuid_str).await {
        Ok(rule) => rule,
        Err(msg) => {
            return htmx_or_flash_redirect(&headers, flash.error(msg), "/sessions/mcp/access");
        }
    };
    let change = RuleChange::deletion(&previous, &auth_user.uuid);
    if let Err(said) = change.announce(&state).await {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(said),
            &format!("/sessions/mcp/access/{uuid_str}"),
        );
    }
    match state
        .access_client
        .delete_access_rule(&uuid_str, change.announced_rule())
        .await
    {
        Ok(()) => {
            crate::services::rule_revoke::revoke_sessions_for_rule_change(
                &state,
                &previous.name,
                &[crate::services::rule_revoke::RuleCohort {
                    user_group_id: previous.user_group_id,
                    asset_group_id: previous.asset_group_id,
                }],
                crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
            )
            .await;
            // SSH, RDP and the others the rule grants end now too, not at the
            // next periodic check.
            if is_mixed(&previous.allowed_protocols) {
                crate::services::mcp_recheck::notify_policy_changed(
                    &state,
                    crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
                )
                .await;
            }
            htmx_or_flash_redirect(
                &headers,
                flash.success("MCP access rule deleted"),
                "/sessions/mcp/access",
            )
        }
        Err(AppError::Conflict(said)) => {
            change.not_written(&state).await;
            htmx_or_flash_redirect(
                &headers,
                flash.error(said),
                &format!("/sessions/mcp/access/{uuid_str}"),
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "MCP access delete failed");
            let made = change.failed_rule(&state, &e, &auth_user.uuid).await;
            let said = failed_change_sentence(&e, made, "Failed to delete MCP access rule");
            htmx_or_flash_redirect(
                &headers,
                flash.error(said),
                &format!("/sessions/mcp/access/{uuid_str}"),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blank tool name in the posted modes is ignored; the "All assets"
    /// group is listed first, the others by name.
    #[test]
    fn blank_tool_names_are_ignored_and_the_virtual_group_comes_first() {
        let (allow, hitl, plan) = columns_from_modes(&[
            ("  ".into(), "allow".into()),
            ("echo".into(), "allow".into()),
        ]);
        assert_eq!(allow, Some(vec!["echo".to_string()]));
        assert_eq!((hitl, plan), (None, None));

        let option = |id: i32, name: &str, kind: &str| IpcGroupOption {
            id,
            name: name.into(),
            uuid: String::new(),
            kind: kind.into(),
        };
        let groups = map_groups(vec![
            option(2, "zeta", "static"),
            option(1, "All assets", ASSET_GROUP_KIND_ALL),
            option(3, "Alpha", "static"),
        ]);
        let names: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["All assets", "Alpha", "zeta"]);
        assert!(groups[0].is_virtual);
    }

    #[test]
    fn access_rule_data_json_defaults_mcp_drift_iam() {
        let json = r#"{
            "name": "r",
            "user_group_id": 1,
            "asset_group_id": 2,
            "allowed_protocols": ["mcp"],
            "require_mfa": false,
            "require_approval": false,
            "is_active": true,
            "priority": 0
        }"#;
        let data: AccessRuleData = serde_json::from_str(json).expect("AccessRuleData");
        assert_eq!(data.mcp_drift_iam, "suspend_group");
    }

    #[test]
    fn parse_form_missing_drift_iam_is_blank() {
        let body = b"csrf_token=x&name=r&user_group_id=1&asset_group_id=2";
        let f = parse_mcp_access_form(body);
        assert!(f.mcp_drift_iam.is_empty());
        assert_eq!(
            mcp_drift_iam_from_form(&f.mcp_drift_iam).ok().as_deref(),
            Some("suspend_group")
        );
    }

    #[test]
    fn parse_form_unknown_drift_iam_is_rejected() {
        let body = b"mcp_drift_iam=999";
        let f = parse_mcp_access_form(body);
        assert_eq!(f.mcp_drift_iam, "999");
        assert!(mcp_drift_iam_from_form(&f.mcp_drift_iam).is_err());
    }

    #[test]
    fn parse_form_all_off_writes_an_empty_allow_list() {
        let body = b"csrf_token=x&name=r&user_group_id=1&asset_group_id=2&mcp_tool_mode%5Becho%5D=off&mcp_tool_mode%5Bwrite%5D=off";
        let f = parse_mcp_access_form(body);
        assert_eq!(
            f.mcp_tool_modes,
            vec![
                ("echo".into(), "off".into()),
                ("write".into(), "off".into())
            ]
        );
        assert_eq!(
            columns_from_modes(&f.mcp_tool_modes),
            (Some(vec![]), None, None),
            "all Off must deny, not fall back to the catalogue"
        );
    }

    #[test]
    fn parse_form_ignores_legacy_checkbox_fields() {
        let body = b"mcp_tools=echo&mcp_hitl_tools=echo&mcp_require_plan_tools=write";
        let f = parse_mcp_access_form(body);
        assert!(f.mcp_tool_modes.is_empty());
        assert_eq!(
            columns_from_modes(&f.mcp_tool_modes),
            (Some(vec![]), None, None)
        );
    }

    #[test]
    fn parse_form_collects_one_mode_per_tool() {
        let body = b"mcp_tool_mode%5Becho%5D=hitl&mcp_tool_mode%5Bwrite%5D=require_plan&mcp_tool_mode%5Becho%5D=allow";
        let f = parse_mcp_access_form(body);
        let (allow, hitl, plan) = columns_from_modes(&f.mcp_tool_modes);
        assert_eq!(allow, Some(vec!["echo".into(), "write".into()]));
        assert_eq!(hitl, None, "last echo=allow must drop HITL");
        assert_eq!(plan, Some(vec!["write".into()]));
    }

    #[test]
    fn unique_tools_trims_sorts_dedups() {
        assert_eq!(unique_tools(&[]), None);
        assert_eq!(unique_tools(&["".into(), "  ".into()]), None);
        assert_eq!(
            unique_tools(&[" write ".into(), "echo".into(), "echo".into()]),
            Some(vec!["echo".into(), "write".into()])
        );
    }

    #[test]
    fn keep_approved_names_drops_pending() {
        let approved = ["add_ticket_comment".to_string()]
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(
            keep_approved_names(
                Some(vec![
                    "add_ticket_comment".into(),
                    "restart_service".into(),
                    "deploy_release".into()
                ]),
                &approved
            ),
            Some(vec!["add_ticket_comment".into()])
        );
        assert_eq!(
            keep_approved_names(Some(vec!["restart_service".into()]), &approved),
            Some(vec![]),
            "an allow-list emptied by the filter stays deny-all"
        );
        assert_eq!(keep_approved_names(None, &approved), None);
    }

    #[test]
    fn columns_from_modes_derives_sql_without_impossible_combos() {
        assert_eq!(columns_from_modes(&[]), (Some(vec![]), None, None));
        assert_eq!(
            columns_from_modes(&[("echo".into(), "off".into())]),
            (Some(vec![]), None, None)
        );
        assert_eq!(
            columns_from_modes(&[("echo".into(), "allow".into())]),
            (Some(vec!["echo".into()]), None, None)
        );
        assert_eq!(
            columns_from_modes(&[("echo".into(), "hitl".into())]),
            (Some(vec!["echo".into()]), Some(vec!["echo".into()]), None)
        );
        assert_eq!(
            columns_from_modes(&[("echo".into(), "require_plan".into())]),
            (Some(vec!["echo".into()]), None, Some(vec!["echo".into()]))
        );
        assert_eq!(
            columns_from_modes(&[
                ("echo".into(), "allow".into()),
                ("hitl_demo".into(), "hitl".into()),
                ("read_demo_file".into(), "require_plan".into()),
                ("write_secret".into(), "off".into()),
            ]),
            (
                Some(vec![
                    "echo".into(),
                    "hitl_demo".into(),
                    "read_demo_file".into()
                ]),
                Some(vec!["hitl_demo".into()]),
                Some(vec!["read_demo_file".into()])
            )
        );
    }

    #[test]
    fn matrix_mode_plan_wins_and_catalogue_is_not_consulted() {
        let allowed: std::collections::HashSet<&str> = ["echo", "write"].into_iter().collect();
        let hitl: std::collections::HashSet<&str> = ["echo"].into_iter().collect();
        let plan: std::collections::HashSet<&str> = ["echo"].into_iter().collect();
        assert_eq!(
            matrix_mode("echo", true, &allowed, &hitl, &plan),
            "require_plan"
        );
        assert_eq!(matrix_mode("write", true, &allowed, &hitl, &plan), "allow");
        assert_eq!(matrix_mode("other", true, &allowed, &hitl, &plan), "off");
        let empty = std::collections::HashSet::new();
        assert_eq!(
            matrix_mode("echo", false, &empty, &empty, &empty),
            "off",
            "unrestricted rule shows Off"
        );
        assert_eq!(
            matrix_mode("echo", false, &empty, &hitl, &empty),
            "hitl",
            "legacy HITL column still renders HITL"
        );
    }

    #[test]
    fn sections_group_unique_tools_and_share_colliding_names() {
        let catalog = vec![
            GroupCatalogTool {
                name: "echo".into(),
                description: "Echo a message".into(),
                descriptions_diverge: true,
                asset_names: vec!["MCP OPS".into(), "MCP SERVER".into()],
            },
            GroupCatalogTool {
                name: "ping_ops".into(),
                description: "Ping".into(),
                descriptions_diverge: false,
                asset_names: vec!["MCP OPS".into()],
            },
            GroupCatalogTool {
                name: "read_demo_file".into(),
                description: "Read a file".into(),
                descriptions_diverge: false,
                asset_names: vec!["MCP SERVER".into()],
            },
        ];
        let sections = sections_from_group_catalog(catalog, Some(&["echo".into()]), None, None);
        assert_eq!(sections.len(), 3);
        assert_eq!(sections[0].heading, SHARED_HEADING);
        assert!(!sections[0].hint.is_empty());
        assert_eq!(sections[0].tools.len(), 1);
        assert_eq!(sections[0].tools[0].name, "echo");
        assert!(sections[0].tools[0].shared);
        assert_eq!(sections[0].tools[0].asset_label, "MCP OPS · MCP SERVER");
        assert!(sections[0].tools[0].descriptions_diverge);
        assert_eq!(sections[0].tools[0].mode, "allow");

        assert_eq!(sections[1].heading, "MCP OPS");
        assert_eq!(sections[1].badge_label, "MCP");
        assert_eq!(sections[1].tools[0].name, "ping_ops");
        assert!(!sections[1].tools[0].shared);
        assert_eq!(sections[1].tools[0].mode, "off");

        assert_eq!(sections[2].heading, "MCP SERVER");
        assert_eq!(sections[2].badge_label, "MCP");
        assert_eq!(sections[2].tools[0].name, "read_demo_file");
        assert!(sections[0].badge_label.is_empty());
    }

    /// A tool whose asset has no name is still shown.
    #[test]
    fn a_tool_of_an_unnamed_asset_is_not_hidden() {
        let catalog = vec![GroupCatalogTool {
            name: "echo".into(),
            description: String::new(),
            descriptions_diverge: false,
            asset_names: vec![],
        }];
        let sections = sections_from_group_catalog(catalog, None, None, None);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].heading, "Unnamed asset");
        assert_eq!(sections[0].tools[0].name, "echo");
    }

    #[test]
    fn matrix_never_invents_require_plan_from_catalogue_only_tools() {
        let catalog = vec![GroupCatalogTool {
            name: "add_ticket_comment".into(),
            description: "Intended for HITL".into(),
            descriptions_diverge: false,
            asset_names: vec!["MCP OPS".into()],
        }];
        let sections = sections_from_group_catalog(catalog, Some(&[]), None, None);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].tools[0].name, "add_ticket_comment");
        assert_eq!(
            sections[0].tools[0].mode, "off",
            "Approve on the asset must not display HITL / Require plan"
        );
    }

    #[test]
    fn matrix_never_shows_saved_names_outside_the_approved_catalogue() {
        let sections = sections_from_group_catalog(
            Vec::new(),
            Some(&["read_demo_file".into(), "add_ticket_comment".into()]),
            Some(&["add_ticket_comment".into()]),
            Some(&["read_demo_file".into()]),
        );
        assert!(
            sections.is_empty(),
            "a deleted asset or a pending tool must leave no row on the rule"
        );
        let catalog = vec![GroupCatalogTool {
            name: "echo".into(),
            description: String::new(),
            descriptions_diverge: false,
            asset_names: vec!["MCP OPS".into()],
        }];
        let sections = sections_from_group_catalog(
            catalog,
            Some(&["echo".into(), "ghost".into()]),
            None,
            None,
        );
        let names: Vec<&str> = sections
            .iter()
            .flat_map(|s| s.tools.iter().map(|t| t.name.as_str()))
            .collect();
        assert_eq!(names, vec!["echo"]);
    }

    #[test]
    fn unposted_modes_keep_saved_require_plan() {
        let approved = ["echo".to_string(), "read_demo_file".to_string()]
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        let form = vec![("add_ticket_comment".into(), "off".into())];
        let allow = vec!["echo".into(), "read_demo_file".into()];
        let plan = vec!["read_demo_file".into()];
        let merged = with_unposted_modes(&form, Some(&allow), None, Some(&plan), &approved);
        let (a, h, p) = columns_from_modes(&merged);
        assert_eq!(h, None);
        assert_eq!(p, Some(vec!["read_demo_file".into()]));
        assert_eq!(a, Some(vec!["echo".into(), "read_demo_file".into()]));
    }

    #[test]
    fn unposted_modes_drop_names_no_longer_approved() {
        let approved = ["echo".to_string()]
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        let allow = vec!["echo".into(), "read_demo_file".into()];
        let plan = vec!["read_demo_file".into()];
        let merged = with_unposted_modes(&[], Some(&allow), None, Some(&plan), &approved);
        let (a, h, p) = columns_from_modes(&merged);
        assert_eq!((a, h, p), (Some(vec!["echo".into()]), None, None));
    }

    #[test]
    fn saved_names_not_approved_are_not_kept_on_save() {
        let approved = ["add_ticket_comment".to_string()]
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(
            keep_approved_names(
                Some(vec!["read_demo_file".into(), "add_ticket_comment".into()]),
                &approved,
            ),
            Some(vec!["add_ticket_comment".into()])
        );
    }

    #[test]
    fn access_refusal_is_recognised_for_the_flash() {
        assert!(is_tools_refusal(&format!(
            "{}: create_task",
            shared::mcp_policy::RULE_TOOLS_NOT_APPROVED
        )));
        assert!(!is_tools_refusal("Failed to update access rule: db"));
    }

    #[test]
    fn tools_summary_counts_allow_mode_only() {
        let allow = vec![
            "echo".to_string(),
            "hitl_demo".to_string(),
            "read_demo_file".to_string(),
        ];
        let hitl = vec!["hitl_demo".to_string()];
        let plan = vec!["read_demo_file".to_string()];
        assert_eq!(
            tools_summary_from_columns(Some(&allow), Some(&hitl), Some(&plan)),
            "allow 1 · HITL 1 · plan 1"
        );
        assert_eq!(
            tools_summary_from_columns(None, None, None),
            "grants nothing · HITL 0 · plan 0"
        );
    }

    #[test]
    fn allows_mcp_and_mixed_labels() {
        assert!(allows_mcp(&["mcp".into()]));
        assert!(allows_mcp(&["ssh".into(), "mcp".into()]));
        assert!(!allows_mcp(&["ssh".into()]));
        assert!(!is_mixed(&["mcp".into()]));
        assert!(is_mixed(&["mcp".into(), "rdp".into()]));
        assert_eq!(other_protocols_label(&["rdp".into(), "mcp".into()]), "rdp");
        assert_eq!(tools_label(None, "all"), "all");
        assert_eq!(tools_label(Some(&[]), "all"), "(empty)");
        assert_eq!(
            tools_label(Some(&["echo".into(), "write".into()]), "all"),
            "echo, write"
        );
    }

    /// Both saves take "Require approval" from the form, and the one form
    /// the two pages share has the box: a rule never keeps a stored value
    /// the page does not show.
    #[test]
    fn both_saves_read_the_approval_box_of_the_shared_form() {
        let src = include_str!("mcp_access.rs");
        let code = src.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert_eq!(
            code.matches("require_approval: form.require_approval.is_some()")
                .count(),
            2
        );
        for page in [
            include_str!("../../../templates/mcp/access_create.html"),
            include_str!("../../../templates/mcp/access_edit.html"),
        ] {
            assert!(page.contains(r#"{% include "mcp/access_form_fields.html" %}"#));
        }
        let form = include_str!("../../../templates/mcp/access_form_fields.html");
        assert_eq!(form.matches(r#"name="require_approval""#).count(), 1);
    }

    proptest::proptest! {
        /// Whatever else is posted and in whatever order, the box is on
        /// exactly when its field is there.
        #[test]
        fn the_approval_box_is_on_exactly_when_posted(
            mut fields in proptest::collection::vec(("[a-z_]{1,20}", ".{0,20}"), 0..8),
            ticked in proptest::bool::ANY,
            at in 0usize..8,
        ) {
            fields.retain(|(k, _)| k != "require_approval");
            if ticked {
                fields.insert(at.min(fields.len()), ("require_approval".into(), "true".into()));
            }
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(&fields)
                .finish();
            let form = parse_mcp_access_form(body.as_bytes());
            proptest::prop_assert_eq!(form.require_approval.is_some(), ticked);
        }
    }
}
