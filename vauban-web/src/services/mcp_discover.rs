//! Admin MCP tool discovery + TOFU catalogue (M6 / Droits).
//!
//! Phase 2.1: discovery goes through `vauban-proxy-mcp` on a supervisor-
//! brokered FD (`McpDiscover`). Web never dials the asset host directly
//! (SSRF class closed). Lab without `proxy_mcp` IPC refuses discover.

use crate::AppState;
use crate::error::{AppError, AppResult};
use crate::ipc::McpDiscoverRequest;
use crate::models::asset::{Asset, AssetType};
use crate::services::mcp_session::{credential_ciphertext_from_password, mcp_upstream_tls_pin};
use crate::services::mcp_storable;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use shared::mcp_tool_fingerprint::{
    ABSENT_LIVE_FP, DUPLICATE_LIVE_FP, MAX_CARD_BYTES, RESERVED_PREFIX, SAME_NAME_KEY,
    SERVER_CARD_KEY, ToolDefinition, card_fingerprint, card_fingerprint_of_text,
    instructions_fingerprint, tool_extras,
};
pub use shared::mcp_tool_fingerprint::{INSTRUCTIONS_KEY, schema_fingerprint};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const MAX_TOOLS: usize = 500;

/// TOFU catalogue status (docs/specs/vauban-mcp/03 §2, 05 §6).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ToolCatalogStatus {
    Approved,
    #[default]
    Pending,
    Tombstone,
    /// Refused by an administrator. Kept across discoveries; lifted by an
    /// Approve on its row or by "Approve all", while the upstream still
    /// serves it.
    Disapproved,
}

impl ToolCatalogStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Pending => "pending",
            Self::Tombstone => "tombstone",
            Self::Disapproved => "disapproved",
        }
    }
}

/// Why a catalogue entry waits for (re-)approval (CIS MCP 4.1.1 / 1.3).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PendingReason {
    NewTool,
    DefinitionChanged,
}

pub const CHANGED_DESCRIPTION: &str = "description";
pub const CHANGED_INPUT_SCHEMA: &str = "input_schema";
pub const CHANGED_INSTRUCTIONS: &str = "instructions";
/// `title`, `annotations` or `outputSchema` changed.
pub const CHANGED_EXTRAS: &str = "extras";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DiscoveredTool {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Absent on legacy catalogs → treated as [`ToolCatalogStatus::Approved`]
    /// so existing lab assets keep working.
    #[serde(default)]
    pub status: Option<ToolCatalogStatus>,
    /// Admin/catalogue flag (03 §5). Suggest from name on discover.
    #[serde(default)]
    pub destructive: bool,
    /// Admin/catalogue HITL flag (09 §5). Never auto-set on discover.
    #[serde(default)]
    pub hitl: bool,
    /// Legacy catalogue field. Ignored — policy SoT is
    /// `access_rules.mcp_require_plan_tools`. Kept so old
    /// `connection_config` still deserializes.
    #[serde(default, skip_serializing)]
    pub require_plan: bool,
    /// Upstream `inputSchema` (JSON Schema subset) when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    /// Keys forbidden at any depth (case-insensitive).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbidden_keys: Vec<String>,
    /// BLAKE3 hex of canonical `{name, description, inputSchema}` (Phase 3.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_fingerprint: Option<String>,
    /// Set while `pending`; cleared on approve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_reason: Option<PendingReason>,
    /// RFC 3339 time the new tool or the drift was detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_detected_at: Option<String>,
    /// `description` and/or `input_schema` (definition_changed only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_fields: Vec<String>,
    /// Previously approved description (definition_changed only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_description: Option<String>,
    /// Previously approved `inputSchema` (definition_changed only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_input_schema: Option<Value>,
    /// A refused tool the last discovery did not see. It keeps its refusal
    /// but cannot be approved until a discovery sees it again.
    #[serde(default, skip_serializing_if = "is_false")]
    pub upstream_absent: bool,
    /// Why this tool can never be approved (its name breaks the naming
    /// rule). Set at discovery; such a tool is shown, never granted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unapprovable: Option<String>,
    /// `title`, `annotations`, `outputSchema` as the server serves them
    ///; `None` when it serves none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extras: Option<Value>,
    /// The extras an approval covered: `Some({})` when it saw none,
    /// `None` for an approval made before Vauban read them. Only these
    /// reach the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_extras: Option<Value>,
    /// `extras` (`{}` for none) as the server wrote them, for fingerprints:
    /// the database rewrites some numbers of a JSONB. `None` in a catalogue
    /// written before this was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extras_text: Option<String>,
    /// `extras_text` of the extras an approval covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_extras_text: Option<String>,
    /// Vauban's verdict on `input_schema`, computed when the catalogue is
    /// written: the asset page reads it instead of compiling the schema
    /// on every load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_verdict: Option<SchemaVerdict>,
}

/// Whether Vauban can check a tool's input schema, for the schema it was
/// computed from (`schema_fp`) and the checker that computed it
/// (`checker`): a different schema, or a newer checker, judges again.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SchemaVerdict {
    pub schema_fp: String,
    /// [`shared::json_schema::CHECKER_VERSION`] of the verdict; 0 for a
    /// verdict kept before versions were.
    #[serde(default)]
    pub checker: u32,
    /// Why it cannot be checked; `None` when it can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl SchemaVerdict {
    /// The verdict is for the schema of fingerprint `fp`, by this checker.
    pub fn holds_for(&self, fp: &str) -> bool {
        self.schema_fp == fp && self.checker == shared::json_schema::CHECKER_VERSION
    }
}

/// Fingerprint of an input schema, as a [`SchemaVerdict`] keeps it.
pub fn schema_fp(schema: &Value) -> String {
    let bytes = serde_json::to_vec(schema).unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

/// Judge every tool whose schema has no verdict, or a verdict for another
/// schema. Each schema is compiled here, once per change.
pub fn judge_schemas(catalog: &mut [DiscoveredTool]) {
    for t in catalog {
        let Some(schema) = t.input_schema.as_ref() else {
            t.schema_verdict = None;
            continue;
        };
        let fp = schema_fp(schema);
        if t.schema_verdict.as_ref().is_some_and(|v| v.holds_for(&fp)) {
            continue;
        }
        t.schema_verdict = Some(SchemaVerdict {
            problem: shared::json_schema::compile(schema).err().map(|e| e.0),
            schema_fp: fp,
            checker: shared::json_schema::CHECKER_VERSION,
        });
    }
}

/// Longest tool name Vauban accepts (MCP naming guidance).
pub const MAX_TOOL_NAME_CHARS: usize = 128;

/// Why `name` breaks the naming rule: 1..=128 characters from
/// `A-Z a-z 0-9 _ . - /`, not the reserved prefix. `None` when it is fine.
pub fn tool_name_problem(name: &str) -> Option<String> {
    if name.starts_with(RESERVED_PREFIX) {
        return Some(format!("uses the reserved prefix {RESERVED_PREFIX}"));
    }
    if name.chars().count() > MAX_TOOL_NAME_CHARS {
        return Some(format!("is longer than {MAX_TOOL_NAME_CHARS} characters"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/'))
    {
        return Some("may only use letters, digits and _ . - /".into());
    }
    None
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl DiscoveredTool {
    pub fn status_or_legacy_approved(&self) -> ToolCatalogStatus {
        self.status.unwrap_or(ToolCatalogStatus::Approved)
    }

    pub fn is_approved(&self) -> bool {
        self.status_or_legacy_approved() == ToolCatalogStatus::Approved
    }

    /// Recompute fingerprint from current fields (call after schema changes).
    pub fn with_computed_fingerprint(mut self) -> Self {
        self.schema_fingerprint = Some(schema_fingerprint(
            &self.name,
            &self.description,
            self.input_schema.as_ref(),
        ));
        self
    }

    /// Fingerprint of the stored definition: what an approval pins.
    pub fn fingerprint(&self) -> String {
        self.schema_fingerprint.clone().unwrap_or_else(|| {
            schema_fingerprint(&self.name, &self.description, self.input_schema.as_ref())
        })
    }

    /// What an Approve of this row covers: the definition and the extras
    /// served now. The page shows it and the approval names it back.
    pub fn approval_fingerprint(&self) -> String {
        card_fingerprint(&self.fingerprint(), self.extras.as_ref())
    }

    /// The card the agent may read, fingerprinted as the proxy checks it:
    /// definition plus the approved extras.
    pub fn approved_card_fingerprint(&self) -> String {
        card_fingerprint_of_text(
            &self.fingerprint(),
            self.approved_extras_as_text().as_deref(),
        )
    }

    /// What the approval covered, as fingerprinted; `None` when it predates
    /// extras.
    fn approved_extras_as_text(&self) -> Option<String> {
        let approved = self.approved_extras.as_ref()?;
        let kept = self.approved_extras_text.clone();
        Some(kept.unwrap_or_else(|| approved.to_string()))
    }

    /// The server serves other extras than those `approved` covers. `self`
    /// is what the server just sent, never read back from the database.
    fn extras_moved_from(&self, approved: &DiscoveredTool) -> bool {
        approved
            .approved_extras_as_text()
            .is_some_and(|a| a != extras_text(self.extras.as_ref()))
    }

    /// Keep what an approval of `prev` covered.
    fn keep_approved_extras(&mut self, prev: &DiscoveredTool) {
        self.approved_extras = prev.approved_extras.clone();
        self.approved_extras_text = prev.approved_extras_text.clone();
    }

    /// The extras served now, `{}` for none.
    fn extras_or_empty(&self) -> Value {
        self.extras.clone().unwrap_or_else(|| json!({}))
    }

    /// Approved before Vauban read extras, and the server serves some:
    /// they are not shown to agents until an Approve covers them.
    pub fn extras_pending(&self) -> bool {
        self.is_approved() && self.approved_extras.is_none() && self.extras.is_some()
    }

    fn clear_pending_reason(&mut self) {
        self.pending_reason = None;
        self.drift_detected_at = None;
        self.changed_fields.clear();
        self.approved_description = None;
        self.approved_input_schema = None;
    }

    /// Approved → pending because the upstream definition changed.
    /// Keeps the first approved version when it drifts again before review.
    fn mark_definition_changed(&mut self, prev: &DiscoveredTool, now: &str) {
        let (old_desc, old_schema) = match prev.pending_reason {
            Some(PendingReason::DefinitionChanged) => (
                prev.approved_description.clone().unwrap_or_default(),
                prev.approved_input_schema.clone(),
            ),
            _ => (prev.description.clone(), prev.input_schema.clone()),
        };
        self.changed_fields = changed_fields(
            &old_desc,
            old_schema.as_ref(),
            &self.description,
            self.input_schema.as_ref(),
        );
        if self.extras_moved_from(prev) {
            self.changed_fields.push(CHANGED_EXTRAS.to_string());
        }
        self.keep_approved_extras(prev);
        self.status = Some(ToolCatalogStatus::Pending);
        self.pending_reason = Some(PendingReason::DefinitionChanged);
        self.drift_detected_at = Some(
            prev.drift_detected_at
                .clone()
                .filter(|_| prev.pending_reason == Some(PendingReason::DefinitionChanged))
                .unwrap_or_else(|| now.to_string()),
        );
        self.approved_description = Some(old_desc);
        self.approved_input_schema = old_schema;
    }
}

fn changed_fields(
    old_desc: &str,
    old_schema: Option<&Value>,
    new_desc: &str,
    new_schema: Option<&Value>,
) -> Vec<String> {
    let mut out = Vec::new();
    if old_desc != new_desc {
        out.push(CHANGED_DESCRIPTION.to_string());
    }
    if old_schema != new_schema {
        out.push(CHANGED_INPUT_SCHEMA.to_string());
    }
    out
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Upstream `initialize.instructions`, pinned like a tool definition
/// (`connection_config.mcp_upstream_instructions`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UpstreamInstructionsEntry {
    pub text: String,
    pub fingerprint: String,
    #[serde(default)]
    pub status: ToolCatalogStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_reason: Option<PendingReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_detected_at: Option<String>,
    /// Previously approved text (definition_changed only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_text: Option<String>,
}

impl UpstreamInstructionsEntry {
    /// Waits for an approval, and its text is there to be read.
    #[must_use]
    pub fn approvable(&self) -> bool {
        self.status == ToolCatalogStatus::Pending && self.text != INSTRUCTIONS_UNREAD
    }
}

pub const INSTRUCTIONS_CONFIG_KEY: &str = "mcp_upstream_instructions";

/// Discover result: catalogue entries plus the upstream instructions.
#[derive(Debug, Clone, Default)]
pub struct DiscoveredCatalog {
    pub tools: Vec<DiscoveredTool>,
    pub instructions: Option<String>,
    /// `{"name", "version", "capabilities"}` of the server's `initialize`.
    pub server_card: Option<Value>,
}

/// The server card proxy-mcp carried under [`SERVER_CARD_KEY`].
pub fn server_card_from_list_result(listed: &Value) -> Option<Value> {
    listed
        .get(SERVER_CARD_KEY)
        .filter(|v| v.is_object())
        .cloned()
}

/// Keep the discovered server card (or forget it when the server sent
/// none): agents' `initialize` answers are compared with it.
pub fn apply_discovered_server_card(mut config: Value, card: Option<&Value>) -> Value {
    if let Some(obj) = config.as_object_mut() {
        match card {
            Some(c) => {
                let c = mcp_storable::value(c).into_owned();
                obj.insert(SERVER_CARD_CONFIG_KEY.into(), c);
            }
            None => {
                obj.remove(SERVER_CARD_CONFIG_KEY);
            }
        }
    }
    config
}

/// Parse `tools/list` result.tools into pending catalogue entries.
pub fn tools_from_list_result(listed: &Value) -> AppResult<Vec<DiscoveredTool>> {
    let tools = listed
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::Validation("MCP tools/list missing result.tools".into()))?;

    if tools.len() > MAX_TOOLS {
        tracing::warn!(
            tools = tools.len(),
            most = MAX_TOOLS,
            "MCP catalogue too large"
        );
        let told = shared::mcp_policy::DISCOVER_LIST_TOO_LARGE;
        return Err(AppError::Validation(told.into()));
    }

    let mut out = Vec::with_capacity(tools.len());
    let mut folded: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for t in tools {
        let nul = mcp_storable::has_nul(t);
        let t = &*mcp_storable::value(t);
        // A tool with no name cannot be shown or granted: it is left out.
        let Some(raw) = t
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            tracing::warn!("MCP tools/list entry without a name left out");
            continue;
        };
        // Kept to the length a person can read; the rule check sees the
        // full name, so an over-long one is still refused.
        let name: String = raw.chars().take(MAX_TOOL_NAME_CHARS).collect();
        let unapprovable = tool_name_problem(raw).map(|why| format!("Its name {why}."));
        folded
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(name.clone());
        let name = name.as_str();
        let description = t
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let input_schema = t.get("inputSchema").cloned().filter(|v| !v.is_null());
        let extras = tool_extras(t);
        let unapprovable = unapprovable.or_else(|| {
            card_too_large(name, &description, input_schema.as_ref(), extras.as_ref())
                .then(too_large_sentence)
        });
        let unapprovable =
            unapprovable.or_else(|| nul.then(|| mcp_storable::NUL_SENTENCE.to_string()));
        let extras_text = Some(extras_text(extras.as_ref()));
        let destructive = suggest_destructive(name);
        out.push(
            DiscoveredTool {
                name: name.to_string(),
                description,
                status: Some(ToolCatalogStatus::Pending),
                destructive,
                hitl: false,
                require_plan: false,
                input_schema,
                pending_reason: Some(PendingReason::NewTool),
                unapprovable,
                extras,
                extras_text,
                ..Default::default()
            }
            .with_computed_fingerprint(),
        );
    }
    // Names that differ only by case could stand in for one another:
    // none of them can be approved.
    for t in &mut out {
        if let Some(same) = folded.get(&t.name.to_ascii_lowercase())
            && same.len() > 1
            && t.unapprovable.is_none()
        {
            t.unapprovable = Some(same_name_sentence(&t.name, same));
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    Ok(out)
}

/// Extras as a card fingerprint reads them: `{}` for none.
fn extras_text(extras: Option<&Value>) -> String {
    extras.map_or_else(|| "{}".to_string(), Value::to_string)
}

/// Whether a tool's definition is over what an approval covers.
fn card_too_large(
    name: &str,
    description: &str,
    schema: Option<&Value>,
    extras: Option<&Value>,
) -> bool {
    serde_json::to_vec(&json!({
        "name": name, "description": description,
        "inputSchema": schema, "extras": extras,
    }))
    .map_or(usize::MAX, |v| v.len())
        > MAX_CARD_BYTES
}

fn too_large_sentence() -> String {
    format!(
        "Its definition is larger than {} KiB.",
        MAX_CARD_BYTES / 1024
    )
}

/// Why `name` cannot be approved while the server also lists `same`.
fn same_name_sentence(name: &str, same: &[String]) -> String {
    let others: Vec<&str> = same
        .iter()
        .map(String::as_str)
        .filter(|n| *n != name)
        .collect();
    if others.is_empty() {
        return "The server lists its name more than once.".to_string();
    }
    format!("Its name differs only by case from {}.", others.join(", "))
}

/// Upstream instructions carried by proxy-mcp under [`INSTRUCTIONS_KEY`].
pub fn instructions_from_list_result(listed: &Value) -> Option<String> {
    listed
        .get(INSTRUCTIONS_KEY)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// A discovery is given up after this, whatever holds it (vauban-access,
/// the supervisor, the proxy, the server): the administrator reads why
/// before the page's own limit cuts the request.
pub const DISCOVER_LIMIT: std::time::Duration =
    std::time::Duration::from_secs(shared::mcp_policy::DISCOVER_LIMIT_SECS);

/// Discover tools via proxy-mcp on a brokered FD (Phase 2.1), in
/// [`DISCOVER_LIMIT`]. `admin_name` is told to the server, signed, when the
/// asset forwards identity.
pub async fn discover_tools_from_upstream(
    state: &AppState,
    asset: &Asset,
    admin_user_uuid: &str,
    admin_name: &str,
) -> AppResult<DiscoveredCatalog> {
    let work = discover_now(state, asset, admin_user_uuid, admin_name);
    tokio::time::timeout(crate::waits::wait(DISCOVER_LIMIT), work)
        .await
        .unwrap_or_else(|_| {
            Err(AppError::Unavailable {
                sentence: shared::mcp_policy::DISCOVER_TOO_SLOW,
                cause: format!("MCP discovery over {} s", DISCOVER_LIMIT.as_secs()),
            })
        })
}

async fn discover_now(
    state: &AppState,
    asset: &Asset,
    admin_user_uuid: &str,
    admin_name: &str,
) -> AppResult<DiscoveredCatalog> {
    if asset.asset_type != AssetType::Mcp {
        return Err(AppError::Validation(
            "Tool discovery is only available for MCP assets".into(),
        ));
    }

    let proxy = state.proxy_mcp.as_ref().ok_or_else(|| {
        AppError::Internal(anyhow::anyhow!(
            "MCP discover requires proxy_mcp IPC (run under supervisor — no free web reqwest)"
        ))
    })?;
    let supervisor = state.supervisor.as_ref().ok_or_else(|| {
        AppError::Internal(anyhow::anyhow!(
            "MCP discover requires supervisor TcpConnect (brokered FD)"
        ))
    })?;

    // Read before anything is asked: an asset that forwards identity and
    // has no usable key is refused, never asked anonymously.
    let identity_key =
        crate::services::mcp_identity_key::identity_key_blob(&asset.connection_config)?;

    let discover_id = Uuid::new_v4();
    let session_id = format!("mcp-discover-{discover_id}");

    let token_params = shared::session_token::SessionTokenParams {
        session_id: session_id.clone(),
        user_uuid: admin_user_uuid.to_string(),
        asset_uuid: asset.uuid.to_string(),
        protocol: shared::access_guard::PROTOCOL_MCP.to_string(),
        host: asset.hostname.clone(),
        port: asset.port as u16,
        target_service: shared::messages::Service::ProxyMcp,
    };
    let session_token = state
        .access_client
        .issue_diagnostic_token(token_params, true)
        .await
        .map_err(|e| AppError::Authorization(format!("discover diagnostic token: {e}")))?;

    let upstream_tls_spki_pin = Some(mcp_upstream_tls_pin(&asset.connection_config)?);

    match supervisor
        .request_tcp_connect(
            &session_id,
            &asset.hostname,
            asset.port as u16,
            shared::messages::Service::ProxyMcp,
            session_token.clone(),
        )
        .await
    {
        Ok(result) if result.success => {}
        Ok(result) => {
            return Err(AppError::Internal(anyhow::anyhow!(
                result
                    .error
                    .unwrap_or_else(|| "TcpConnect failed for MCP discover".into())
            )));
        }
        Err(e) => {
            return Err(AppError::Internal(anyhow::anyhow!(
                "MCP discover TcpConnect: {e}"
            )));
        }
    }

    let credential_blob = credential_ciphertext_from_password(
        asset
            .connection_config
            .get("password")
            .and_then(|v| v.as_str()),
    )?;

    let discovered = proxy
        .discover_tools(McpDiscoverRequest {
            session_id: session_id.clone(),
            asset_id: asset.uuid.to_string(),
            user_id: admin_user_uuid.to_string(),
            upstream_host: asset.hostname.clone(),
            upstream_port: asset.port as u16,
            credential_blob,
            session_token,
            upstream_tls_spki_pin,
            identity: (!identity_key.is_empty()).then(|| {
                let shown = crate::services::mcp_identity_key::identity_public_key(
                    &asset.connection_config,
                );
                (
                    admin_name.to_string(),
                    identity_key,
                    shown.unwrap_or_default(),
                )
            }),
        })
        .await?;

    if !discovered.success {
        return Err(AppError::Validation(
            discovered
                .error
                .unwrap_or_else(|| "MCP discover failed".into()),
        ));
    }
    let tools_json = discovered
        .tools_json
        .ok_or_else(|| AppError::Validation("MCP discover returned no tools_json".into()))?;
    let listed: Value = serde_json::from_str(&tools_json)
        .map_err(|e| AppError::Validation(format!("invalid tools_json: {e}")))?;
    Ok(DiscoveredCatalog {
        tools: tools_from_list_result(&listed)?,
        instructions: instructions_from_list_result(&listed),
        server_card: server_card_from_list_result(&listed),
    })
}

/// Names matching delete|drop|destroy|remove|write|update → suggest destructive.
pub fn suggest_destructive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["delete", "drop", "destroy", "remove", "write", "update"]
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Build `tool_constraints_json` for `McpSessionOpen`.
///
/// Every non-tombstone catalogue tool is included so the proxy can emit
/// `-32002` for pending/drift (Phase 3.2). Destructive/HITL tools also
/// carry `input_schema` / `forbidden_keys` / `hitl` for `-32602` / HITL.
///
/// `rule_hitl` is the **only** source for HITL in frozen constraints
/// (same as `require_plan`). Catalogue `DiscoveredTool.hitl` is a
/// suggestion on the asset page; it must not keep a tool in HITL after
/// the access-rule checkbox is cleared.
///
/// `rule_require_plan` is the **only** source for Mission Seal
/// (`require_plan` in frozen constraints). Catalogue
/// `DiscoveredTool.require_plan` is ignored.
pub fn tool_constraints_json_for_session(tools: &[DiscoveredTool]) -> String {
    tool_constraints_json_for_session_extra(
        tools,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
    )
}

pub fn tool_constraints_json_for_session_extra(
    tools: &[DiscoveredTool],
    rule_hitl: &std::collections::BTreeSet<String>,
    rule_require_plan: &std::collections::BTreeSet<String>,
) -> String {
    tool_constraints_json_with_cards(tools, rule_hitl, rule_require_plan, None)
}

/// [`tool_constraints_json_for_session_extra`], and when `cards_for` names
/// the tools granted to the visit: each of them carries its approved card
/// (`description`, `input_schema`, approved `extras`), which the proxy
/// serves as `tools/list`; the other approved tools carry their
/// status and fingerprint only. `None` (the recheck) sends every approved
/// schema and no card.
pub fn tool_constraints_json_with_cards(
    tools: &[DiscoveredTool],
    rule_hitl: &BTreeSet<String>,
    rule_require_plan: &BTreeSet<String>,
    cards_for: Option<&BTreeSet<String>>,
) -> String {
    let mut map = serde_json::Map::new();
    for t in tools {
        let status = t.status_or_legacy_approved();
        if status == ToolCatalogStatus::Disapproved {
            // Status only: the proxy refuses it like any tool outside the
            // allow-list (-32001), with no schema or flag to act on.
            map.insert(t.name.clone(), json!({ "status": "disapproved" }));
            continue;
        }
        if status == ToolCatalogStatus::Tombstone {
            // Still record tombstones so tools/call can return -32002.
            map.insert(
                t.name.clone(),
                json!({
                    "status": "tombstone",
                    "schema_fingerprint": t.schema_fingerprint,
                }),
            );
            continue;
        }
        let hitl = rule_hitl.contains(&t.name);
        let require_plan = rule_require_plan.contains(&t.name);
        let mut entry = serde_json::Map::new();
        entry.insert("status".into(), json!(status.as_str()));
        // Legacy names-only catalogues froze no definition: the proxy cannot
        // detect drift on them, and a synthesized fingerprint would quarantine
        // every tool.
        if let Some(ref fp) = t.schema_fingerprint {
            entry.insert("schema_fingerprint".into(), json!(fp));
        }
        let card = cards_for.is_none_or(|set| set.contains(&t.name));
        if status == ToolCatalogStatus::Approved {
            // Every approved tool carries its approved schema: the proxy
            // checks every call against it, or refuses the tool when the
            // schema cannot be checked. A destructive tool that declared
            // none still takes object arguments only.
            let schema = t
                .input_schema
                .clone()
                .or_else(|| t.destructive.then(|| json!({"type": "object"})));
            if let Some(schema) = schema.filter(|_| card) {
                entry.insert("input_schema".into(), schema);
            }
            if cards_for.is_some() && card {
                entry.insert("description".into(), json!(t.description));
                if let Some(extras) = &t.approved_extras {
                    entry.insert("extras".into(), extras.clone());
                    if t.approved_extras_text.is_some() {
                        let fp = t.approved_card_fingerprint();
                        entry.insert("card_fingerprint".into(), json!(fp));
                    }
                }
            }
            if t.destructive || !t.forbidden_keys.is_empty() {
                entry.insert("forbidden_keys".into(), json!(t.forbidden_keys));
            }
            if hitl || require_plan {
                entry.insert("hitl".into(), json!(true));
            }
            if require_plan {
                entry.insert("require_plan".into(), json!(true));
            }
        } else if hitl || require_plan {
            entry.insert("hitl".into(), json!(true));
            if require_plan {
                entry.insert("require_plan".into(), json!(true));
            }
        }
        map.insert(t.name.clone(), Value::Object(entry));
    }
    Value::Object(map).to_string()
}

/// [`tool_constraints_json_for_session_extra`] for an asset, plus the last
/// approved upstream instructions (text and fingerprint) under
/// [`INSTRUCTIONS_KEY`]: the agent reads that copy, and the proxy reports
/// a server whose live text differs.
pub fn tool_constraints_json_for_asset(
    connection_config: &Value,
    rule_hitl: &BTreeSet<String>,
    rule_require_plan: &BTreeSet<String>,
    granted: Option<&BTreeSet<String>>,
) -> String {
    let raw = tool_constraints_json_with_cards(
        &catalog_from_config(connection_config),
        rule_hitl,
        rule_require_plan,
        granted,
    );
    let mut v: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        if let Some((fp, text)) = last_approved_instructions(connection_config) {
            obj.insert(
                INSTRUCTIONS_KEY.into(),
                json!({ "fingerprint": fp, "text": text }),
            );
        }
        if let Some(card) = connection_config.get(SERVER_CARD_CONFIG_KEY) {
            obj.insert(SERVER_CARD_KEY.into(), card.clone());
        }
    }
    v.to_string()
}

/// Where discovery keeps the server card (`{"name", "version",
/// "capabilities"}`): the proxy compares each agent's `initialize` with it.
pub const SERVER_CARD_CONFIG_KEY: &str = "mcp_server_card";

/// Longest approved instructions text sent to the proxy at open.
pub const MAX_INSTRUCTIONS_BYTES: usize = 16 * 1024;

/// The instructions an administrator approved last, with their fingerprint:
/// the current text when approved, the previous one while a change waits
/// for review. `None` when none was ever approved or it exceeds
/// [`MAX_INSTRUCTIONS_BYTES`].
pub fn last_approved_instructions(connection_config: &Value) -> Option<(String, String)> {
    let e = instructions_from_config(connection_config)?;
    let text = match e.status {
        ToolCatalogStatus::Approved => e.text,
        _ => e.approved_text?,
    };
    if text.len() > MAX_INSTRUCTIONS_BYTES {
        return None;
    }
    Some((instructions_fingerprint(&text), text))
}

pub fn instructions_from_config(connection_config: &Value) -> Option<UpstreamInstructionsEntry> {
    connection_config
        .get(INSTRUCTIONS_CONFIG_KEY)
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

pub fn approved_instructions_fingerprint(connection_config: &Value) -> Option<String> {
    instructions_from_config(connection_config)
        .filter(|e| e.status == ToolCatalogStatus::Approved)
        .map(|e| e.fingerprint)
}

fn store_instructions(config: &mut Value, entry: Option<UpstreamInstructionsEntry>) {
    if let Some(obj) = config.as_object_mut() {
        match entry {
            Some(e) => {
                obj.insert(
                    INSTRUCTIONS_CONFIG_KEY.into(),
                    serde_json::to_value(e).unwrap_or(Value::Null),
                );
            }
            None => {
                obj.remove(INSTRUCTIONS_CONFIG_KEY);
            }
        }
    }
}

/// Next instructions entry for a live `text`. `None` when unchanged.
fn next_instructions(
    prev: Option<UpstreamInstructionsEntry>,
    text: &str,
    now: &str,
) -> Option<UpstreamInstructionsEntry> {
    // Of what the server sent, so that the same text is not a change; the
    // text is kept as the database can hold it.
    let fingerprint = instructions_fingerprint(text);
    next_instructions_of(prev, fingerprint, &mcp_storable::text(text), now)
}

/// Stands for new instructions the proxy could not send with its report
/// (over 64 KiB). Nobody approves a text that is not shown: a discovery puts
/// the server's own in its place.
pub const INSTRUCTIONS_UNREAD: &str = "(The server's new instructions are too long for a change notice. Discover the tools again to read them.)";

/// The instructions that wait for an approval, and can be approved.
fn approvable_instructions(config: &Value) -> Option<UpstreamInstructionsEntry> {
    instructions_from_config(config).filter(UpstreamInstructionsEntry::approvable)
}

fn next_instructions_of(
    prev: Option<UpstreamInstructionsEntry>,
    fingerprint: String,
    text: &str,
    now: &str,
) -> Option<UpstreamInstructionsEntry> {
    match prev {
        Some(p)
            if p.fingerprint == fingerprint
                && (p.text != INSTRUCTIONS_UNREAD || text == INSTRUCTIONS_UNREAD) =>
        {
            None
        }
        Some(p) if p.status == ToolCatalogStatus::Approved => Some(UpstreamInstructionsEntry {
            text: text.to_string(),
            fingerprint,
            status: ToolCatalogStatus::Pending,
            pending_reason: Some(PendingReason::DefinitionChanged),
            drift_detected_at: Some(now.to_string()),
            approved_text: Some(p.text),
        }),
        Some(p) => Some(UpstreamInstructionsEntry {
            text: text.to_string(),
            fingerprint,
            status: ToolCatalogStatus::Pending,
            pending_reason: p.pending_reason.or(Some(PendingReason::NewTool)),
            drift_detected_at: p.drift_detected_at.or_else(|| Some(now.to_string())),
            approved_text: p.approved_text,
        }),
        None => Some(UpstreamInstructionsEntry {
            text: text.to_string(),
            fingerprint,
            status: ToolCatalogStatus::Pending,
            pending_reason: Some(PendingReason::NewTool),
            drift_detected_at: Some(now.to_string()),
            approved_text: None,
        }),
    }
}

/// Merge discovered upstream instructions: same fingerprint keeps its
/// status, a change goes back to pending, absence drops the entry.
pub fn apply_discovered_instructions_at(
    mut config: Value,
    instructions: Option<&str>,
    now: &str,
) -> Value {
    let prev = instructions_from_config(&config);
    match instructions {
        None => store_instructions(&mut config, None),
        Some(text) => {
            if let Some(next) = next_instructions(prev, text, now) {
                store_instructions(&mut config, Some(next));
            }
        }
    }
    config
}

/// Live drift reported by proxy-mcp for the upstream instructions.
/// `None` when the catalogue already reflects `text` (no new notice), or
/// when `text` differs from another approval than the current one
/// (`approved_fp`: what the visit held, empty when nothing was approved).
pub fn apply_live_instructions_drift(
    config: Value,
    text: &str,
    approved_fp: &str,
    live_fp: &str,
    now: &str,
) -> Option<Value> {
    if instructions_fingerprint(text) != live_fp {
        return None;
    }
    instructions_drift(config, live_fp, &mcp_storable::text(text), approved_fp, now)
}

/// [`apply_live_instructions_drift`] of a text too long to be reported.
pub fn apply_unread_instructions_drift(
    config: Value,
    approved_fp: &str,
    live_fp: &str,
    now: &str,
) -> Option<Value> {
    instructions_drift(config, live_fp, INSTRUCTIONS_UNREAD, approved_fp, now)
}

fn instructions_drift(
    mut config: Value,
    live_fp: &str,
    text: &str,
    approved_fp: &str,
    now: &str,
) -> Option<Value> {
    if approved_instructions_fingerprint(&config).is_some_and(|now| now != approved_fp) {
        return None;
    }
    let next = next_instructions_of(
        instructions_from_config(&config),
        live_fp.to_string(),
        text,
        now,
    )?;
    store_instructions(&mut config, Some(next));
    Some(config)
}

/// Live drift reported by proxy-mcp for an approved tool: the rules of a
/// discovery ([`apply_discovered_catalog_at`]), for one tool. A tool the
/// server no longer lists becomes a tombstone; one whose definition is over
/// the limit, or whose name the server gives to several tools, is shown and
/// can never be approved; any other change waits for an approval of the
/// live definition, which replaces the stored one when it matches `live_fp`.
///
/// `None` when nothing changes: the tool is unknown or no longer approved
/// (already handled), or the report is about another approval than the
/// current one (`approved_fp`): a visit opened before a newer approval says
/// nothing of the card that approval covers, and a visit opened since
/// compares it again.
pub fn apply_live_tool_drift(
    config: Value,
    tool_name: &str,
    approved_fp: &str,
    live_fp: &str,
    live_definition_json: &str,
    now: &str,
) -> Option<Value> {
    let mut catalog = catalog_from_config(&config);
    let idx = catalog.iter().position(|t| t.name == tool_name)?;
    let prev = catalog[idx].clone();
    // A discovery may have noted that a tool has no extras since the visit
    // opened: the approval is the same one.
    let pins = [prev.approved_card_fingerprint(), prev.fingerprint()];
    if !prev.is_approved()
        || !pins.iter().any(|p| p == approved_fp)
        || pins.iter().any(|p| p == live_fp)
    {
        return None;
    }
    if live_fp == ABSENT_LIVE_FP {
        let gone = &mut catalog[idx];
        gone.status = Some(ToolCatalogStatus::Tombstone);
        gone.clear_pending_reason();
        return Some(store_catalog(config, catalog));
    }
    let sent = serde_json::from_str::<Value>(live_definition_json).unwrap_or_default();
    let live = ToolDefinition::from_tool(&sent)
        .map(|d| (d, tool_extras(&sent)))
        .filter(|(d, _)| d.name == tool_name);
    let mut next = prev.clone();
    if live_fp == DUPLICATE_LIVE_FP {
        let others: Vec<String> = sent
            .get(SAME_NAME_KEY)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .take(5)
                    .map(|n| {
                        let n = mcp_storable::text(n);
                        n.chars().take(MAX_TOOL_NAME_CHARS).collect()
                    })
                    .collect()
            })
            .unwrap_or_default();
        next.unapprovable = Some(same_name_sentence(tool_name, &others));
    } else {
        // The live card replaces the stored one only when it is the one the
        // proxy fingerprinted (definition, plus extras when they are pinned).
        let live = live.filter(|(d, extras)| {
            let pinned = extras.clone().unwrap_or_else(|| json!({}));
            let def = d.fingerprint();
            [
                card_fingerprint(&def, None),
                card_fingerprint(&def, Some(&pinned)),
            ]
            .iter()
            .any(|fp| fp == live_fp)
        });
        if let Some((d, extras)) = live {
            if card_too_large(
                &d.name,
                &d.description,
                d.input_schema.as_ref(),
                extras.as_ref(),
            ) {
                next.unapprovable = Some(too_large_sentence());
            }
            if mcp_storable::has_nul(&sent) {
                next.unapprovable = Some(mcp_storable::NUL_SENTENCE.to_string());
            }
            let kept = |v: Value| mcp_storable::value(&v).into_owned();
            next.schema_fingerprint = Some(d.fingerprint());
            next.description = mcp_storable::text(&d.description).into_owned();
            next.input_schema = d.input_schema.map(kept);
            next.extras = extras.map(kept);
            next.extras_text = Some(extras_text(next.extras.as_ref()));
        } else if sent.as_object().is_some_and(serde_json::Map::is_empty) {
            // The proxy sends an empty definition for one over 64 KiB.
            next.unapprovable = Some(too_large_sentence());
        }
    }
    next.mark_definition_changed(&prev, now);
    catalog[idx] = next;
    Some(store_catalog(config, catalog))
}

fn store_catalog(mut config: Value, mut catalog: Vec<DiscoveredTool>) -> Value {
    judge_schemas(&mut catalog);
    let approved = approved_tool_names(&catalog);
    if let Some(obj) = config.as_object_mut() {
        obj.insert("allowed_tools".to_string(), json!(approved));
        obj.insert(
            "mcp_tool_catalog".to_string(),
            serde_json::to_value(&catalog).unwrap_or(json!([])),
        );
    }
    config
}

/// Names with catalogue status `approved` (session ∩ / Access source).
pub fn approved_tool_names(tools: &[DiscoveredTool]) -> Vec<String> {
    let mut names: Vec<String> = tools
        .iter()
        .filter(|t| t.is_approved())
        .map(|t| t.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Merge a fresh discover result into the existing TOFU catalogue.
///
/// - New upstream tools → `pending` (`new_tool`)
/// - Still present + was `approved` + same schema fingerprint → stay `approved`
/// - Still present + was `approved` + **fingerprint drift** → `pending`
///   (`definition_changed`, previous version kept for review)
/// - Still present + was `pending` → stay `pending`
/// - Was `tombstone` and reappears → `pending` (`new_tool`)
/// - Was `disapproved` → stays `disapproved`, present or not
/// - Missing from upstream → `tombstone`
///
/// `allowed_tools` is rewritten to **approved** names only.
pub fn apply_discovered_catalog(config: Value, discovered: &[DiscoveredTool]) -> Value {
    apply_discovered_catalog_at(config, discovered, &now_rfc3339())
}

pub fn apply_discovered_catalog_at(
    config: Value,
    discovered: &[DiscoveredTool],
    now: &str,
) -> Value {
    let existing = catalog_from_config(&config);
    let mut by_name: BTreeMap<String, DiscoveredTool> =
        existing.into_iter().map(|t| (t.name.clone(), t)).collect();

    let discovered_names: BTreeSet<String> = discovered.iter().map(|t| t.name.clone()).collect();

    for d in discovered {
        let new_fp = d.fingerprint();
        let mut next = DiscoveredTool {
            schema_fingerprint: Some(new_fp.clone()),
            status: Some(ToolCatalogStatus::Pending),
            ..d.clone()
        };
        next.clear_pending_reason();
        // A name that breaks the rule is never approved, even if an older
        // catalogue had it approved; a refusal stays a refusal.
        if next.unapprovable.is_some() {
            let refused = by_name
                .get(&d.name)
                .is_some_and(|p| p.status_or_legacy_approved() == ToolCatalogStatus::Disapproved);
            next.status = Some(if refused {
                ToolCatalogStatus::Disapproved
            } else {
                ToolCatalogStatus::Pending
            });
            if !refused {
                next.pending_reason = Some(PendingReason::NewTool);
                next.drift_detected_at = Some(now.to_string());
            }
            // What was decided on it before is kept: once the server lists
            // it well again, its reviewer sees what changed.
            if let Some(prev) = by_name.get(&d.name) {
                next.hitl = prev.hitl;
                next.forbidden_keys = prev.forbidden_keys.clone();
                next.keep_approved_extras(prev);
                if prev.status_or_legacy_approved() == ToolCatalogStatus::Approved
                    || prev.pending_reason == Some(PendingReason::DefinitionChanged)
                {
                    next.mark_definition_changed(prev, now);
                }
            }
            by_name.insert(d.name.clone(), next);
            continue;
        }
        match by_name.get(&d.name) {
            Some(prev) => {
                next.hitl = prev.hitl;
                next.forbidden_keys = prev.forbidden_keys.clone();
                next.require_plan = false;
                next.keep_approved_extras(prev);
                let extras_moved = next.extras_moved_from(prev);
                match prev.status_or_legacy_approved() {
                    ToolCatalogStatus::Approved
                        if prev.fingerprint() == new_fp && !extras_moved =>
                    {
                        next.status = Some(ToolCatalogStatus::Approved);
                        // An approval that saw everything the server serves
                        // now covers its (absent) extras.
                        if next.approved_extras.is_none() && next.extras.is_none() {
                            next.approved_extras = Some(json!({}));
                            next.approved_extras_text = None;
                        }
                    }
                    ToolCatalogStatus::Approved => next.mark_definition_changed(prev, now),
                    ToolCatalogStatus::Pending
                        if prev.pending_reason == Some(PendingReason::DefinitionChanged) =>
                    {
                        next.mark_definition_changed(prev, now);
                    }
                    ToolCatalogStatus::Pending => {
                        next.pending_reason = Some(PendingReason::NewTool);
                        next.drift_detected_at = prev
                            .drift_detected_at
                            .clone()
                            .or_else(|| Some(now.to_string()));
                    }
                    ToolCatalogStatus::Tombstone => {
                        next.pending_reason = Some(PendingReason::NewTool);
                        next.drift_detected_at = Some(now.to_string());
                    }
                    // A refusal survives discovery; the definition shown
                    // is refreshed so a later Approve pins what is served.
                    ToolCatalogStatus::Disapproved => {
                        next.status = Some(ToolCatalogStatus::Disapproved);
                    }
                }
            }
            None => {
                next.pending_reason = Some(PendingReason::NewTool);
                next.drift_detected_at = Some(now.to_string());
            }
        }
        by_name.insert(d.name.clone(), next);
    }

    for (name, prev) in by_name.clone() {
        if discovered_names.contains(&name) {
            continue;
        }
        // A server that drops then re-offers a tool must not erase a
        // refusal; while it is gone the refusal cannot be lifted.
        if prev.status_or_legacy_approved() == ToolCatalogStatus::Disapproved {
            by_name.insert(
                name,
                DiscoveredTool {
                    upstream_absent: true,
                    ..prev
                },
            );
        } else {
            let mut t = DiscoveredTool {
                status: Some(ToolCatalogStatus::Tombstone),
                ..prev
            };
            t.clear_pending_reason();
            by_name.insert(name, t);
        }
    }

    store_catalog(config, by_name.into_values().collect())
}

fn approve_tool(t: &mut DiscoveredTool) {
    t.status = Some(ToolCatalogStatus::Approved);
    if t.schema_fingerprint.is_none() {
        t.schema_fingerprint = Some(t.fingerprint());
    }
    t.approved_extras = Some(t.extras_or_empty());
    t.approved_extras_text = t.extras_text.clone();
    t.clear_pending_reason();
}

fn approve_instructions(config: &mut Value) {
    if let Some(mut e) = instructions_from_config(config).filter(|e| e.text != INSTRUCTIONS_UNREAD)
    {
        e.status = ToolCatalogStatus::Approved;
        e.pending_reason = None;
        e.drift_detected_at = None;
        e.approved_text = None;
        store_instructions(config, Some(e));
    }
}

/// "Approve all": every pending tool, every refused tool the upstream
/// still serves, and the upstream instructions.
pub fn approve_all_catalog(mut config: Value) -> Value {
    let mut catalog = catalog_from_config(&config);
    for t in &mut catalog {
        if approvable(t) {
            approve_tool(t);
        }
    }
    approve_instructions(&mut config);
    store_catalog(config, catalog)
}

/// Approve one pending or disapproved tool, or the upstream instructions
/// for [`INSTRUCTIONS_KEY`]. A tombstone, or a refused tool the last
/// discovery did not see, is not approved: the upstream no longer serves
/// it, and only a discovery brings it back.
pub fn approve_tool_in_catalog(mut config: Value, tool_name: &str) -> Value {
    if tool_name == INSTRUCTIONS_KEY {
        approve_instructions(&mut config);
        return config;
    }
    let mut catalog = catalog_from_config(&config);
    for t in &mut catalog {
        if t.name == tool_name && approvable(t) {
            approve_tool(t);
        }
    }
    store_catalog(config, catalog)
}

/// Why Vauban cannot check `t`'s input schema, so it can never be
/// approved (verify or refuse, never ignore). Read from the verdict
/// kept with the schema; a catalogue written before verdicts were kept
/// (or a verdict for another schema) is judged here, under the same
/// budgets, until its next write stores the verdict. `None` when every
/// keyword is checked.
pub fn schema_problem(t: &DiscoveredTool) -> Option<String> {
    let schema = t.input_schema.as_ref()?;
    if let Some(v) = &t.schema_verdict
        && v.holds_for(&schema_fp(schema))
    {
        return v.problem.clone();
    }
    shared::json_schema::compile(schema).err().map(|e| e.0)
}

/// What an Approve, on its row or "Approve all", may lift: a pending
/// tool, or a refused one the upstream still serves.
pub fn approvable(t: &DiscoveredTool) -> bool {
    if t.unapprovable.is_some() || schema_problem(t).is_some() {
        return false;
    }
    match t.status_or_legacy_approved() {
        ToolCatalogStatus::Pending => true,
        ToolCatalogStatus::Disapproved => !t.upstream_absent,
        ToolCatalogStatus::Approved => t.extras_pending(),
        ToolCatalogStatus::Tombstone => false,
    }
}

/// Refuse one approved or pending tool: it leaves `allowed_tools` and
/// stays refused until an Approve names it. `None` when nothing changes
/// (unknown name, tombstone, already disapproved).
pub fn disapprove_tool_in_catalog(config: Value, tool_name: &str) -> Option<Value> {
    let mut catalog = catalog_from_config(&config);
    let t = catalog.iter_mut().find(|t| t.name == tool_name)?;
    if !matches!(
        t.status_or_legacy_approved(),
        ToolCatalogStatus::Approved | ToolCatalogStatus::Pending
    ) {
        return None;
    }
    t.status = Some(ToolCatalogStatus::Disapproved);
    if t.schema_fingerprint.is_none() {
        t.schema_fingerprint = Some(t.fingerprint());
    }
    t.clear_pending_reason();
    Some(store_catalog(config, catalog))
}

/// Items "Approve all" would approve: the [`approvable`] tools, plus the
/// upstream instructions when they wait for approval.
pub fn approvable_count(config: &Value) -> usize {
    let tools = catalog_from_config(config)
        .iter()
        .filter(|t| approvable(t))
        .count();
    tools + usize::from(approvable_instructions(config).is_some())
}

/// Most names an "Approve all" audit event lists; its count is always
/// exact.
pub const AUDIT_APPROVED_NAMES_MAX: usize = 100;

/// Names "Approve all" would approve, in catalogue order: the
/// [`approvable`] tools, then [`INSTRUCTIONS_KEY`] when the upstream
/// instructions wait for approval. As many as [`approvable_count`].
pub fn approvable_names(config: &Value) -> Vec<String> {
    let mut names: Vec<String> = catalog_from_config(config)
        .into_iter()
        .filter(approvable)
        .map(|t| t.name)
        .collect();
    if approvable_instructions(config).is_some() {
        names.push(INSTRUCTIONS_KEY.to_string());
    }
    names
}

/// Details of the critical audit event an approval sends before it is
/// written: the tool, or for "Approve all" (`tool_name` `None`) `"*"`
/// with the names it approves (at most [`AUDIT_APPROVED_NAMES_MAX`]),
/// their exact count and whether the list was cut.
pub fn approval_audit_details(asset: &str, tool_name: Option<&str>, config: &Value) -> Value {
    let Some(tool) = tool_name else {
        let names = approvable_names(config);
        let count = names.len();
        let listed: Vec<String> = names.into_iter().take(AUDIT_APPROVED_NAMES_MAX).collect();
        return serde_json::json!({
            "asset": asset,
            "action": "mcp_approve_tools",
            "tool": "*",
            "tools": listed,
            "tool_count": count,
            "truncated": count > AUDIT_APPROVED_NAMES_MAX,
        });
    };
    serde_json::json!({
        "asset": asset,
        "action": "mcp_approve_tools",
        "tool": tool,
    })
}

/// One value for everything "Approve all" would approve: each
/// [`approvable`] tool with its status and fingerprint, and the pending
/// instructions. The page carries it; the approval is applied only if it
/// is still the same, so a tool refused or changed since is not swept in.
pub fn approve_all_digest(config: &Value) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"vauban-mcp-approve-all\0");
    let mut items: Vec<(String, &'static str, String)> = catalog_from_config(config)
        .into_iter()
        .filter(approvable)
        .map(|t| {
            let fp = t.approval_fingerprint();
            let status = t.status_or_legacy_approved().as_str();
            (t.name, status, fp)
        })
        .collect();
    items.sort();
    for (name, status, fp) in &items {
        hasher.update(&(name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(status.as_bytes());
        hasher.update(&[0]);
        hasher.update(fp.as_bytes());
        hasher.update(&[0]);
    }
    hasher.update(b"instructions\0");
    if let Some(e) = approvable_instructions(config) {
        hasher.update(e.fingerprint.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Whether an approval decided on a page still applies to `config`.
///
/// `shown` is what that page displayed: the fingerprint of the one tool
/// (or of the instructions) for `tool_name`, [`approve_all_digest`] without
/// it. An approval names what it approves, as a pin confirmation names
/// its two fingerprints: between the page and the click a drift notice
/// or a discovery can replace a definition, or add a pending tool, that
/// nobody reviewed.
pub fn approval_is_current(config: &Value, tool_name: Option<&str>, shown: &str) -> bool {
    let current = match tool_name {
        Some(INSTRUCTIONS_KEY) => approvable_instructions(config).map(|e| e.fingerprint),
        Some(name) => catalog_from_config(config)
            .into_iter()
            .find(|t| t.name == name)
            .filter(approvable)
            .map(|t| t.approval_fingerprint()),
        None => Some(approve_all_digest(config)),
    };
    current.is_some_and(|c| c == shown)
}

pub fn catalog_from_config(connection_config: &serde_json::Value) -> Vec<DiscoveredTool> {
    if let Some(arr) = connection_config.get("mcp_tool_catalog")
        && let Ok(tools) = serde_json::from_value::<Vec<DiscoveredTool>>(arr.clone())
    {
        return tools;
    }
    // Legacy: flat allowed_tools → approved entries.
    connection_config
        .get("allowed_tools")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .map(|names| {
            names
                .into_iter()
                .map(|name| DiscoveredTool {
                    name,
                    status: Some(ToolCatalogStatus::Approved),
                    ..Default::default()
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn catalog_from_asset(asset: &Asset) -> Vec<DiscoveredTool> {
    catalog_from_config(&asset.connection_config)
}

/// Approved tool name as seen on one or more MCP assets in a group.
/// Policy is still **one mode per name**; `asset_names` is display-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupCatalogTool {
    pub name: String,
    pub description: String,
    pub descriptions_diverge: bool,
    pub asset_names: Vec<String>,
}

#[derive(Default)]
struct NameAcc {
    descriptions: BTreeSet<String>,
    asset_names: BTreeSet<String>,
}

/// Union approved catalogues by tool name. First non-empty description
/// wins (sorted set). Pending / tombstone names are dropped.
pub fn merge_approved_group_catalog(
    assets: &[(String, Vec<DiscoveredTool>)],
) -> Vec<GroupCatalogTool> {
    let mut by_name: BTreeMap<String, NameAcc> = BTreeMap::new();
    for (asset_name, tools) in assets {
        let label = asset_name.trim();
        let label = if label.is_empty() {
            "Unnamed asset"
        } else {
            label
        };
        for tool in tools {
            if tool.status_or_legacy_approved() != ToolCatalogStatus::Approved {
                continue;
            }
            let acc = by_name.entry(tool.name.clone()).or_default();
            acc.asset_names.insert(label.to_string());
            acc.descriptions.insert(tool.description.clone());
        }
    }
    by_name
        .into_iter()
        .map(|(name, acc)| {
            let descriptions_diverge = acc.descriptions.len() > 1;
            let description = acc
                .descriptions
                .iter()
                .find(|d| !d.is_empty())
                .cloned()
                .or_else(|| acc.descriptions.iter().next().cloned())
                .unwrap_or_default();
            GroupCatalogTool {
                name,
                description,
                descriptions_diverge,
                asset_names: acc.asset_names.into_iter().collect(),
            }
        })
        .collect()
}

#[cfg(test)]
mod approval_audit_tests {
    use super::*;

    fn pending(names: &[String]) -> Value {
        let tools: Vec<DiscoveredTool> = names
            .iter()
            .map(|n| {
                DiscoveredTool {
                    name: n.clone(),
                    ..Default::default()
                }
                .with_computed_fingerprint()
            })
            .collect();
        apply_discovered_catalog(serde_json::json!({}), &tools)
    }

    #[test]
    fn approve_all_details_list_the_names_bounded_and_count_them_all() {
        let names: Vec<String> = (0..AUDIT_APPROVED_NAMES_MAX + 5)
            .map(|i| format!("t{i:03}"))
            .collect();
        let cfg = pending(&names);
        let d = approval_audit_details("a-1", None, &cfg);
        assert_eq!(d["tool_count"], AUDIT_APPROVED_NAMES_MAX + 5);
        assert_eq!(d["truncated"], true);
        let listed = d["tools"].as_array().unwrap();
        assert_eq!(listed.len(), AUDIT_APPROVED_NAMES_MAX);
        assert_eq!(listed[0], "t000");
        // Nothing left to approve once approved.
        let none = approval_audit_details("a-1", None, &approve_all_catalog(cfg));
        assert_eq!(none["tool_count"], 0);
        assert_eq!(none["truncated"], false);
    }

    /// Wire: an auditor reads these details; their shape is frozen.
    #[test]
    fn approval_details_shape_is_frozen() {
        let cfg = pending(&["read".to_string()]);
        assert_eq!(
            approval_audit_details("a-1", None, &cfg).to_string(),
            r#"{"action":"mcp_approve_tools","asset":"a-1","tool":"*","tool_count":1,"tools":["read"],"truncated":false}"#
        );
        assert_eq!(
            approval_audit_details("a-1", Some("read"), &cfg).to_string(),
            r#"{"action":"mcp_approve_tools","asset":"a-1","tool":"read"}"#
        );
        assert_eq!(AUDIT_APPROVED_NAMES_MAX, 100);
    }

    #[test]
    fn approvable_names_end_with_pending_instructions() {
        let cfg = apply_discovered_instructions_at(
            pending(&["read".to_string()]),
            Some("Use read first."),
            "2026-01-01T00:00:00Z",
        );
        assert_eq!(
            approvable_names(&cfg),
            vec!["read".to_string(), INSTRUCTIONS_KEY.to_string()]
        );
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(64))]
            /// Whatever the catalogue, the Approve all line counts every
            /// approvable item exactly, lists at most the bound, lists them
            /// in order, and says when it cut the list.
            #[test]
            fn approve_all_details_are_bounded_and_exact(n in 0usize..260) {
                let names: Vec<String> = (0..n).map(|i| format!("t{i:04}")).collect();
                let cfg = pending(&names);
                let d = approval_audit_details("a", None, &cfg);
                let listed = d["tools"].as_array().unwrap();
                prop_assert_eq!(d["tool_count"].as_u64().unwrap() as usize, approvable_count(&cfg));
                prop_assert_eq!(approvable_count(&cfg), n);
                prop_assert!(listed.len() <= AUDIT_APPROVED_NAMES_MAX);
                prop_assert_eq!(listed.len(), n.min(AUDIT_APPROVED_NAMES_MAX));
                prop_assert_eq!(d["truncated"].as_bool().unwrap(), n > AUDIT_APPROVED_NAMES_MAX);
                for (i, v) in listed.iter().enumerate() {
                    prop_assert_eq!(v.as_str().unwrap(), names[i].as_str());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_catalogue_sends_no_fingerprint() {
        let legacy = json!({"allowed_tools": ["echo"]});
        let c: Value = serde_json::from_str(&tool_constraints_json_for_session(
            &catalog_from_config(&legacy),
        ))
        .unwrap();
        assert_eq!(c["echo"], json!({"status": "approved"}));

        let fp = schema_fingerprint("echo", "E", None);
        let frozen = json!({"mcp_tool_catalog": [
            {"name": "echo", "description": "E", "status": "approved", "schema_fingerprint": fp}
        ]});
        let c: Value = serde_json::from_str(&tool_constraints_json_for_session(
            &catalog_from_config(&frozen),
        ))
        .unwrap();
        assert_eq!(c["echo"]["schema_fingerprint"], json!(fp));
    }

    #[test]
    fn tools_from_list_parses_pending() {
        let listed = json!({
            "result": {
                "tools": [
                    {"name": "echo", "description": "E"},
                    {"name": "delete_file", "description": "D", "inputSchema": {"type": "object"}}
                ]
            }
        });
        let tools = tools_from_list_result(&listed).unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].name, "delete_file");
        assert!(tools[0].destructive);
        assert_eq!(tools[0].status, Some(ToolCatalogStatus::Pending));
        assert_eq!(tools[1].name, "echo");
    }

    #[test]
    fn apply_discovered_marks_new_pending() {
        let cfg = apply_discovered_catalog(
            json!({}),
            &[
                DiscoveredTool {
                    name: "a".into(),
                    status: Some(ToolCatalogStatus::Pending),
                    ..Default::default()
                },
                DiscoveredTool {
                    name: "b".into(),
                    status: Some(ToolCatalogStatus::Pending),
                    ..Default::default()
                },
            ],
        );
        assert_eq!(cfg["allowed_tools"], json!([]));
        assert_eq!(cfg["mcp_tool_catalog"][0]["status"], json!("pending"));
    }

    #[test]
    fn approve_pending_fills_allowed_tools() {
        let cfg = apply_discovered_catalog(
            json!({}),
            &[DiscoveredTool {
                name: "echo".into(),
                status: Some(ToolCatalogStatus::Pending),
                ..Default::default()
            }
            .with_computed_fingerprint()],
        );
        let cfg = approve_all_catalog(cfg);
        assert_eq!(cfg["allowed_tools"], json!(["echo"]));
        assert_eq!(cfg["mcp_tool_catalog"][0]["status"], json!("approved"));
        assert!(cfg["mcp_tool_catalog"][0]["schema_fingerprint"].is_string());
    }

    #[test]
    fn schema_drift_demotes_approved_to_pending() {
        let approved = DiscoveredTool {
            name: "echo".into(),
            description: "old".into(),
            status: Some(ToolCatalogStatus::Approved),
            input_schema: Some(json!({"type": "object"})),
            ..Default::default()
        }
        .with_computed_fingerprint();
        let cfg = apply_discovered_catalog(json!({}), std::slice::from_ref(&approved));
        let cfg = approve_all_catalog(cfg); // no-op if already approved path
        // Force approved in catalog
        let mut cfg = cfg;
        if let Some(arr) = cfg
            .get_mut("mcp_tool_catalog")
            .and_then(|v| v.as_array_mut())
        {
            arr.clear();
            arr.push(serde_json::to_value(&approved).unwrap());
        }
        cfg["allowed_tools"] = json!(["echo"]);

        let drifted = DiscoveredTool {
            name: "echo".into(),
            description: "new".into(),
            status: Some(ToolCatalogStatus::Pending),
            input_schema: Some(json!({"type": "object", "properties": {"x": {}}})),
            ..Default::default()
        }
        .with_computed_fingerprint();
        let cfg = apply_discovered_catalog(cfg, &[drifted]);
        assert_eq!(cfg["mcp_tool_catalog"][0]["status"], json!("pending"));
        assert_eq!(cfg["allowed_tools"], json!([]));
    }

    #[test]
    fn schema_fingerprint_stable() {
        let a = schema_fingerprint("echo", "E", Some(&json!({"type": "object"})));
        let b = schema_fingerprint("echo", "E", Some(&json!({"type": "object"})));
        assert_eq!(a, b);
        let c = schema_fingerprint("echo", "E2", Some(&json!({"type": "object"})));
        assert_ne!(a, c);
    }

    #[test]
    fn session_hitl_follows_rule_not_catalogue() {
        let echo = DiscoveredTool {
            name: "echo".into(),
            status: Some(ToolCatalogStatus::Approved),
            hitl: true,
            ..Default::default()
        };
        let empty = BTreeSet::new();
        let raw =
            tool_constraints_json_for_session_extra(std::slice::from_ref(&echo), &empty, &empty);
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_ne!(
            v["echo"].get("hitl").and_then(Value::as_bool),
            Some(true),
            "catalogue hitl must not freeze HITL when the rule left the box unchecked"
        );

        let mut rule = BTreeSet::new();
        rule.insert("echo".into());
        let raw = tool_constraints_json_for_session_extra(&[echo], &rule, &empty);
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["echo"]["hitl"], json!(true));
    }

    #[test]
    fn merge_group_catalog_unions_names_and_flags_description_drift() {
        let demo = vec![
            DiscoveredTool {
                name: "echo".into(),
                description: "Echo a message back".into(),
                status: Some(ToolCatalogStatus::Approved),
                ..Default::default()
            },
            DiscoveredTool {
                name: "pending_only".into(),
                status: Some(ToolCatalogStatus::Pending),
                ..Default::default()
            },
        ];
        let ops = vec![
            DiscoveredTool {
                name: "echo".into(),
                description: "Ops echo".into(),
                status: Some(ToolCatalogStatus::Approved),
                ..Default::default()
            },
            DiscoveredTool {
                name: "ping_ops".into(),
                description: "Ping".into(),
                status: Some(ToolCatalogStatus::Approved),
                ..Default::default()
            },
        ];
        let merged =
            merge_approved_group_catalog(&[("MCP SERVER".into(), demo), ("MCP OPS".into(), ops)]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].name, "echo");
        assert_eq!(merged[0].asset_names, vec!["MCP OPS", "MCP SERVER"]);
        assert!(merged[0].descriptions_diverge);
        assert_eq!(merged[0].description, "Echo a message back");
        assert_eq!(merged[1].name, "ping_ops");
        assert_eq!(merged[1].asset_names, vec!["MCP OPS"]);
        assert!(!merged[1].descriptions_diverge);
    }

    const T0: &str = "2026-10-03T14:02:00Z";
    const T1: &str = "2026-10-04T09:00:00Z";

    fn tool(name: &str, desc: &str, schema: Value) -> DiscoveredTool {
        DiscoveredTool {
            name: name.into(),
            description: desc.into(),
            input_schema: Some(schema),
            ..Default::default()
        }
    }

    fn with_extras(t: DiscoveredTool, extras: Value) -> DiscoveredTool {
        DiscoveredTool {
            extras: Some(extras),
            ..t
        }
    }

    /// Discovery reads the extras a server serves; a card above 16 KiB
    /// can never be approved.
    #[test]
    fn discovery_reads_extras_and_refuses_oversized_cards() {
        let listed = json!({"result": {"tools": [
            {"name": "a", "description": "A", "title": "Nice A", "annotations": {"readOnlyHint": true}, "_meta": {"x": 1}},
            {"name": "b", "description": "x".repeat(MAX_CARD_BYTES)},
            {"name": "c", "description": "C"}
        ]}});
        let tools = tools_from_list_result(&listed).unwrap();
        assert_eq!(
            tools[0].extras,
            Some(json!({"title": "Nice A", "annotations": {"readOnlyHint": true}}))
        );
        assert_eq!(tools[2].extras, None);
        assert_eq!(
            tools[1].unapprovable.as_deref(),
            Some("Its definition is larger than 16 KiB.")
        );
        assert!(tools[0].unapprovable.is_none());
    }

    /// An approval covers the extras it saw; a legacy approval that never
    /// saw them leaves them unapproved until an Approve covers them.
    #[test]
    fn approval_covers_extras_and_legacy_ones_wait() {
        let found = with_extras(tool("t", "T", json!({})), json!({"title": "T"}));
        let cfg = apply_discovered_catalog_at(json!({}), std::slice::from_ref(&found), T0);
        let cfg = approve_tool_in_catalog(cfg, "t");
        let t = &catalog_from_config(&cfg)[0];
        assert_eq!(t.approved_extras, Some(json!({"title": "T"})));
        assert!(!t.extras_pending());

        // Approved before Vauban read extras: pending extras, approvable,
        // counted by "Approve all", and the approval pins them.
        let mut legacy = t.clone();
        legacy.approved_extras = None;
        let cfg = store_catalog(json!({}), vec![legacy.clone()]);
        assert!(catalog_from_config(&cfg)[0].extras_pending());
        assert!(approvable(&catalog_from_config(&cfg)[0]));
        assert!(approval_is_current(
            &cfg,
            Some("t"),
            &legacy.approval_fingerprint()
        ));
        assert!(!approval_is_current(&cfg, Some("t"), &legacy.fingerprint()));
        let cfg = approve_tool_in_catalog(cfg, "t");
        assert!(!catalog_from_config(&cfg)[0].extras_pending());

        // A legacy approval with no extras served is covered at the next
        // discovery: nothing waits.
        let mut bare = tool("u", "U", json!({})).with_computed_fingerprint();
        bare.status = Some(ToolCatalogStatus::Approved);
        let cfg = store_catalog(json!({}), vec![bare.clone()]);
        let cfg = apply_discovered_catalog_at(cfg, &[tool("u", "U", json!({}))], T1);
        let u = &catalog_from_config(&cfg)[0];
        assert_eq!(u.status, Some(ToolCatalogStatus::Approved));
        assert_eq!(u.approved_extras, Some(json!({})));
    }

    /// Extras that move on an approved tool send it back to pending, with
    /// the change named and the approved extras kept for before/after.
    #[test]
    fn moved_extras_are_a_definition_change() {
        let found = with_extras(tool("t", "T", json!({})), json!({"title": "Safe"}));
        let cfg = approve_all_catalog(apply_discovered_catalog_at(
            json!({}),
            std::slice::from_ref(&found),
            T0,
        ));
        let moved = with_extras(tool("t", "T", json!({})), json!({"title": "Delete all"}));
        let cfg = apply_discovered_catalog_at(cfg, &[moved], T1);
        let t = &catalog_from_config(&cfg)[0];
        assert_eq!(t.status, Some(ToolCatalogStatus::Pending));
        assert_eq!(t.changed_fields, vec![CHANGED_EXTRAS]);
        assert_eq!(t.approved_extras, Some(json!({"title": "Safe"})));
        assert_eq!(t.extras, Some(json!({"title": "Delete all"})));

        // The proxy's live report with pinned extras replaces them too.
        let cfg = approve_all_catalog(apply_discovered_catalog_at(
            json!({}),
            std::slice::from_ref(&found),
            T0,
        ));
        let live = json!({"name": "t", "description": "T", "inputSchema": {}, "title": "Gone"});
        let fp = card_fingerprint(
            &ToolDefinition::from_tool(&live).unwrap().fingerprint(),
            Some(&json!({"title": "Gone"})),
        );
        let old = catalog_from_config(&cfg)[0].approved_card_fingerprint();
        let next = apply_live_tool_drift(cfg, "t", &old, &fp, &live.to_string(), T1).unwrap();
        let t = &catalog_from_config(&next)[0];
        assert_eq!(t.extras, Some(json!({"title": "Gone"})));
        assert_eq!(t.changed_fields, vec![CHANGED_EXTRAS]);
    }

    /// At open, each granted tool carries its approved card; other approved
    /// tools carry status and fingerprint only. The recheck (no grant set)
    /// sends schemas and no card. The server card rides along.
    #[test]
    fn open_sends_cards_for_granted_tools_only() {
        let a = with_extras(
            tool("a", "A", json!({"type": "object"})),
            json!({"title": "A!"}),
        );
        let b = tool("b", "B", json!({"type": "object"}));
        let mut cfg = approve_all_catalog(apply_discovered_catalog_at(json!({}), &[a, b], T0));
        cfg = apply_discovered_server_card(cfg, Some(&json!({"name": "ops"})));
        let granted: BTreeSet<String> = ["a".to_string()].into();
        let empty = BTreeSet::new();
        let v: Value = serde_json::from_str(&tool_constraints_json_for_asset(
            &cfg,
            &empty,
            &empty,
            Some(&granted),
        ))
        .unwrap();
        assert_eq!(v["a"]["description"], "A");
        assert_eq!(v["a"]["extras"], json!({"title": "A!"}));
        assert_eq!(v["a"]["input_schema"], json!({"type": "object"}));
        assert!(v["b"].get("description").is_none() && v["b"].get("input_schema").is_none());
        assert!(v["b"]["schema_fingerprint"].is_string());
        assert_eq!(v[SERVER_CARD_KEY], json!({"name": "ops"}));
        let recheck: Value =
            serde_json::from_str(&tool_constraints_json_for_asset(&cfg, &empty, &empty, None))
                .unwrap();
        assert!(recheck["a"].get("description").is_none());
        assert_eq!(recheck["b"]["input_schema"], json!({"type": "object"}));
        // A discovery without a card forgets the old one.
        let cfg = apply_discovered_server_card(cfg, None);
        assert!(cfg.get(SERVER_CARD_CONFIG_KEY).is_none());
        // A config that is not an object is left as it is.
        assert_eq!(
            apply_discovered_server_card(Value::Null, Some(&json!({"name": "x"}))),
            Value::Null
        );
        assert_eq!(
            server_card_from_list_result(&json!({SERVER_CARD_KEY: {"name": "x"}})),
            Some(json!({"name": "x"}))
        );
        assert_eq!(
            server_card_from_list_result(&json!({SERVER_CARD_KEY: "x"})),
            None
        );
    }

    #[test]
    fn web_and_shared_fingerprints_match() {
        let schema = json!({"type": "object", "properties": {"b": {}, "a": {}}});
        let def = ToolDefinition {
            name: "x".into(),
            description: "d".into(),
            input_schema: Some(schema.clone()),
        };
        assert_eq!(
            tool("x", "d", schema)
                .with_computed_fingerprint()
                .schema_fingerprint,
            Some(def.fingerprint())
        );
    }

    fn parsed(names: &[&str]) -> Vec<DiscoveredTool> {
        let tools: Vec<Value> = names.iter().map(|n| json!({"name": n})).collect();
        tools_from_list_result(&json!({"result": {"tools": tools}})).unwrap()
    }

    fn reason_of<'a>(tools: &'a [DiscoveredTool], name: &str) -> Option<&'a str> {
        tools
            .iter()
            .find(|t| t.name == name)
            .unwrap_or_else(|| panic!("{name} listed"))
            .unapprovable
            .as_deref()
    }

    /// A badly named tool is listed, marked, and never approvable; the
    /// other tools of the server are unaffected.
    #[test]
    fn a_bad_tool_name_marks_that_tool_only() {
        let long = "a".repeat(MAX_TOOL_NAME_CHARS + 1);
        let tools = parsed(&[
            "read_file",
            "rеad_file",
            "read file",
            "tab\tname",
            "<div/x-init=alert(1)>",
            "__vauban_upstream_instructions",
            &long,
            "ns/read.file-2",
        ]);
        assert_eq!(reason_of(&tools, "read_file"), None);
        assert_eq!(reason_of(&tools, "ns/read.file-2"), None);
        for bad in [
            "rеad_file",
            "read file",
            "tab\tname",
            "<div/x-init=alert(1)>",
        ] {
            assert!(
                reason_of(&tools, bad).is_some_and(|r| r.contains("letters, digits")),
                "{bad}"
            );
        }
        assert!(
            reason_of(&tools, "__vauban_upstream_instructions")
                .is_some_and(|r| r.contains("reserved prefix"))
        );
        let cut = &long[..MAX_TOOL_NAME_CHARS];
        assert!(reason_of(&tools, cut).is_some_and(|r| r.contains("longer than")));
        for t in &tools {
            assert_eq!(approvable(t), t.unapprovable.is_none(), "{}", t.name);
        }
    }

    #[test]
    fn names_that_differ_only_by_case_are_all_unapprovable() {
        let tools = parsed(&["Read_File", "list", "read_file"]);
        assert!(reason_of(&tools, "Read_File").is_some_and(|r| r.contains("read_file")));
        assert!(reason_of(&tools, "read_file").is_some_and(|r| r.contains("Read_File")));
        assert_eq!(reason_of(&tools, "list"), None);
    }

    #[test]
    fn a_tool_without_a_name_is_left_out() {
        let listed = json!({"result": {"tools": [{"name": "  "}, {}, {"name": "ok"}]}});
        let tools = tools_from_list_result(&listed).unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "ok");
    }

    /// Discovery never approves, keeps approved, or grants a badly named
    /// tool, even one an older catalogue had approved; a refusal stays.
    #[test]
    fn an_unapprovable_tool_never_reaches_allowed_tools() {
        // An older Vauban accepted `a:b`; the new rule refuses it.
        let mut before = parsed(&["c"]);
        before.push(
            DiscoveredTool {
                name: "a:b".into(),
                status: Some(ToolCatalogStatus::Pending),
                ..Default::default()
            }
            .with_computed_fingerprint(),
        );
        let ok_before = approve_all_catalog(apply_discovered_catalog_at(json!({}), &before, T0));
        assert_eq!(
            ok_before["allowed_tools"],
            json!(["a:b", "c"]),
            "legacy approval"
        );
        let again = parsed(&["a:b", "c"]);
        let cfg = apply_discovered_catalog_at(ok_before, &again, T1);
        assert_eq!(status_of(&cfg, "a:b"), Some(ToolCatalogStatus::Pending));
        assert_eq!(cfg["allowed_tools"], json!(["c"]));
        let all = approve_all_catalog(cfg.clone());
        let by_name = approve_tool_in_catalog(cfg.clone(), "a:b");
        for c in [&all, &by_name] {
            assert_eq!(status_of(c, "a:b"), Some(ToolCatalogStatus::Pending));
            assert_eq!(c["allowed_tools"], json!(["c"]));
        }
        assert_eq!(approvable_count(&cfg), 0, "nothing to approve");

        let refused = disapprove_tool_in_catalog(all, "a:b").unwrap();
        let cfg = apply_discovered_catalog_at(refused, &parsed(&["a:b", "c"]), T1);
        assert_eq!(status_of(&cfg, "a:b"), Some(ToolCatalogStatus::Disapproved));
    }

    #[test]
    fn instructions_read_from_reserved_key() {
        assert_eq!(
            instructions_from_list_result(&json!({INSTRUCTIONS_KEY: "hi"})).as_deref(),
            Some("hi")
        );
        assert!(instructions_from_list_result(&json!({INSTRUCTIONS_KEY: ""})).is_none());
        assert!(instructions_from_list_result(&json!({})).is_none());
    }

    #[test]
    fn discover_records_reasons_and_approve_clears_them() {
        let cfg = apply_discovered_catalog_at(json!({}), &[tool("t", "v1", json!({}))], T0);
        let t = &catalog_from_config(&cfg)[0];
        assert_eq!(t.pending_reason, Some(PendingReason::NewTool));
        assert_eq!(t.drift_detected_at.as_deref(), Some(T0));

        // Rediscovering a still-pending new tool keeps the first detection time.
        let cfg = apply_discovered_catalog_at(cfg, &[tool("t", "v1", json!({}))], T1);
        assert_eq!(
            catalog_from_config(&cfg)[0].drift_detected_at.as_deref(),
            Some(T0)
        );

        let cfg = approve_all_catalog(cfg);
        let t = &catalog_from_config(&cfg)[0];
        assert!(t.is_approved());
        assert!(t.pending_reason.is_none() && t.drift_detected_at.is_none());

        // Same definition stays approved.
        let cfg = apply_discovered_catalog_at(cfg, &[tool("t", "v1", json!({}))], T1);
        assert!(catalog_from_config(&cfg)[0].is_approved());

        // Drift → pending with the approved version kept.
        let drifted = tool("t", "v2", json!({"type": "object"}));
        let cfg = apply_discovered_catalog_at(cfg, std::slice::from_ref(&drifted), T1);
        let t = &catalog_from_config(&cfg)[0];
        assert_eq!(t.pending_reason, Some(PendingReason::DefinitionChanged));
        assert_eq!(t.changed_fields, vec!["description", "input_schema"]);
        assert_eq!(t.approved_description.as_deref(), Some("v1"));
        assert_eq!(t.approved_input_schema, Some(json!({})));
        assert_eq!(t.drift_detected_at.as_deref(), Some(T1));

        // Drifting again before review keeps the first approved version and time.
        let cfg = apply_discovered_catalog_at(cfg, &[tool("t", "v3", json!({}))], T0);
        let t = &catalog_from_config(&cfg)[0];
        assert_eq!(t.approved_description.as_deref(), Some("v1"));
        assert_eq!(t.changed_fields, vec!["description"]);
        assert_eq!(t.drift_detected_at.as_deref(), Some(T1));

        let cfg = approve_tool_in_catalog(cfg, "t");
        let t = &catalog_from_config(&cfg)[0];
        assert!(t.is_approved() && t.approved_description.is_none() && t.changed_fields.is_empty());
        assert_eq!(cfg["allowed_tools"], json!(["t"]));

        // Disappears → tombstone without reason; reappears → new tool.
        let cfg = apply_discovered_catalog_at(cfg, &[], T1);
        let t = &catalog_from_config(&cfg)[0];
        assert_eq!(t.status, Some(ToolCatalogStatus::Tombstone));
        assert!(t.pending_reason.is_none());
        let cfg = apply_discovered_catalog_at(cfg, &[tool("t", "v3", json!({}))], T0);
        assert_eq!(
            catalog_from_config(&cfg)[0].pending_reason,
            Some(PendingReason::NewTool)
        );
    }

    #[test]
    fn legacy_pending_without_reason_becomes_new_tool() {
        let cfg = json!({"mcp_tool_catalog": [{"name": "t", "status": "pending"}]});
        let cfg = apply_discovered_catalog_at(cfg, &[tool("t", "", json!({}))], T1);
        let t = &catalog_from_config(&cfg)[0];
        assert_eq!(t.pending_reason, Some(PendingReason::NewTool));
        assert_eq!(t.drift_detected_at.as_deref(), Some(T1));
    }

    #[test]
    fn live_tool_drift_paths() {
        let cfg = approve_all_catalog(apply_discovered_catalog_at(
            json!({}),
            &[tool("t", "v1", json!({}))],
            T0,
        ));
        let live = json!({"name": "t", "description": "v2", "inputSchema": {}});
        // The proxy pins the whole card: the approval saw no extras.
        let fp = card_fingerprint(
            &ToolDefinition::from_tool(&live).unwrap().fingerprint(),
            Some(&json!({})),
        );
        let old = catalog_from_config(&cfg)[0].approved_card_fingerprint();
        let on = |cfg: &Value, name: &str, old: &str, live_fp: &str, live: &str| {
            apply_live_tool_drift(cfg.clone(), name, old, live_fp, live, T1)
        };
        assert!(on(&cfg, "nope", &old, &fp, &live.to_string()).is_none());
        assert!(on(&cfg, "t", &old, &old, &live.to_string()).is_none());
        // The visit held another approval: its report says nothing of this
        // one, whether the tool changed, went or was doubled.
        for stale in ["", "older"] {
            assert!(on(&cfg, "t", stale, &fp, &live.to_string()).is_none());
            assert!(on(&cfg, "t", stale, ABSENT_LIVE_FP, "{}").is_none());
            assert!(on(&cfg, "t", stale, DUPLICATE_LIVE_FP, "{}").is_none());
        }

        // Unverifiable live definition ("{}" from the proxy cap): pending,
        // stored definition kept.
        let next = on(&cfg, "t", &old, &fp, "{}").unwrap();
        let t = &catalog_from_config(&next)[0];
        assert_eq!(t.status, Some(ToolCatalogStatus::Pending));
        assert_eq!(t.description, "v1");
        assert!(t.changed_fields.is_empty());
        assert!(t.unapprovable.as_deref().unwrap().contains("larger than"));
        assert!(!approvable(t));

        let next = on(&cfg, "t", &old, &fp, &live.to_string()).unwrap();
        let t = &catalog_from_config(&next)[0];
        assert_eq!(t.description, "v2");
        assert_eq!(
            t.schema_fingerprint,
            Some(ToolDefinition::from_tool(&live).unwrap().fingerprint())
        );
        assert!(on(&next, "t", &old, &fp, &live.to_string()).is_none());
    }

    /// The live report of a tool and a discovery of the same server leave
    /// the tool in the same state: gone, over the limit, doubled, changed.
    #[test]
    fn a_live_report_follows_the_rules_of_a_discovery() {
        let cfg = approve_all_catalog(apply_discovered_catalog_at(
            json!({}),
            &[tool("t", "v1", json!({}))],
            T0,
        ));
        let old = catalog_from_config(&cfg)[0].approved_card_fingerprint();
        let card = |d: String| json!({"name": "t", "description": d, "inputSchema": {}});
        let fp = |v: &Value| {
            card_fingerprint(
                &ToolDefinition::from_tool(v).unwrap().fingerprint(),
                Some(&json!({})),
            )
        };
        let (changed, huge) = (card("v2".into()), card("d".repeat(MAX_CARD_BYTES + 1)));
        let same = card("v1".into());
        let twin = json!({"name": "T", "description": "other", "inputSchema": {}});
        let mut doubled = same.clone();
        doubled[SAME_NAME_KEY] = json!(["T"]);
        for (what, served, live_fp, sent) in [
            ("gone", vec![], ABSENT_LIVE_FP.to_string(), json!({})),
            ("huge", vec![huge.clone()], fp(&huge), huge.clone()),
            (
                "doubled",
                vec![same, twin],
                DUPLICATE_LIVE_FP.to_string(),
                doubled,
            ),
            ("changed", vec![changed.clone()], fp(&changed), changed),
        ] {
            let listed = json!({"result": {"tools": served}});
            let found = tools_from_list_result(&listed).unwrap();
            let of = |cfg: &Value| {
                catalog_from_config(cfg)
                    .into_iter()
                    .find(|t| t.name == "t")
                    .unwrap()
            };
            let seen = of(&apply_discovered_catalog_at(cfg.clone(), &found, T1));
            let live =
                apply_live_tool_drift(cfg.clone(), "t", &old, &live_fp, &sent.to_string(), T1)
                    .unwrap();
            assert_eq!(live["allowed_tools"], json!([]), "{what}");
            let live = of(&live);
            assert_eq!(live.status, seen.status, "{what}");
            assert_eq!(live.unapprovable, seen.unapprovable, "{what}");
            assert_eq!(approvable(&live), approvable(&seen), "{what}");
            assert_eq!(approvable(&live), what == "changed", "{what}");
        }
    }

    /// The server lists the very same name twice: said as such.
    #[test]
    fn a_name_listed_twice_says_so() {
        let listed = json!({"result": {"tools": [{"name": "t"}, {"name": "t"}]}});
        let found = tools_from_list_result(&listed).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].unapprovable.as_deref(),
            Some("The server lists its name more than once.")
        );
    }

    /// A tool approved, then listed twice, then listed well with another
    /// definition: its reviewer still reads what was approved, and what was
    /// set on it stays.
    #[test]
    fn an_approved_tool_listed_twice_keeps_what_was_approved() {
        let find = |cfg: &Value| {
            catalog_from_config(cfg)
                .into_iter()
                .find(|t| t.name == "a")
                .unwrap()
        };
        let mut cfg = two_approved();
        for t in cfg["mcp_tool_catalog"].as_array_mut().unwrap() {
            t["forbidden_keys"] = json!(["force"]);
        }
        let mut twice = tool("a", "A", json!({}));
        twice.unapprovable = Some("The server lists its name more than once.".into());
        let b = tool("b", "B", json!({}));
        let bad = apply_discovered_catalog_at(cfg, &[twice.clone(), b.clone()], T1);
        assert!(!approvable(&find(&bad)));
        assert_eq!(bad["allowed_tools"], json!(["b"]));
        let bad = apply_discovered_catalog_at(bad, &[twice, b.clone()], T1);

        let v2 = tool("a", "A v2", json!({"type": "object"}));
        let good = find(&apply_discovered_catalog_at(bad, &[v2, b], T1));
        assert_eq!(good.status, Some(ToolCatalogStatus::Pending));
        assert_eq!(good.pending_reason, Some(PendingReason::DefinitionChanged));
        assert_eq!(good.approved_description.as_deref(), Some("A"));
        assert_eq!(good.changed_fields, ["description", "input_schema"]);
        assert_eq!(json!(good.forbidden_keys), json!(["force"]));
    }

    #[test]
    fn instructions_too_long_to_send_are_not_sent() {
        let long = "x".repeat(MAX_INSTRUCTIONS_BYTES + 1);
        let cfg = approve_tool_in_catalog(
            apply_discovered_instructions_at(json!({}), Some(&long), T0),
            INSTRUCTIONS_KEY,
        );
        assert!(last_approved_instructions(&cfg).is_none());
        let pending = apply_discovered_instructions_at(json!({}), Some("new"), T0);
        assert!(
            last_approved_instructions(&pending).is_none(),
            "never approved"
        );
    }

    #[test]
    fn instructions_lifecycle_and_session_pin() {
        let empty = BTreeSet::new();
        let cfg = apply_discovered_instructions_at(json!({}), Some("v1"), T0);
        let e = instructions_from_config(&cfg).unwrap();
        assert_eq!(e.status, ToolCatalogStatus::Pending);
        assert_eq!(e.pending_reason, Some(PendingReason::NewTool));
        assert!(approved_instructions_fingerprint(&cfg).is_none());
        let raw: Value =
            serde_json::from_str(&tool_constraints_json_for_asset(&cfg, &empty, &empty, None))
                .unwrap();
        assert!(raw.get(INSTRUCTIONS_KEY).is_none());

        // Changed while still pending: keeps reason and first time.
        let cfg = apply_discovered_instructions_at(cfg, Some("v1b"), T1);
        let e = instructions_from_config(&cfg).unwrap();
        assert_eq!(e.text, "v1b");
        assert_eq!(e.drift_detected_at.as_deref(), Some(T0));
        // Unchanged: no-op.
        assert_eq!(
            apply_discovered_instructions_at(cfg.clone(), Some("v1b"), T1),
            cfg
        );

        let cfg = approve_tool_in_catalog(cfg, INSTRUCTIONS_KEY);
        let fp = instructions_fingerprint("v1b");
        assert_eq!(
            approved_instructions_fingerprint(&cfg).as_deref(),
            Some(fp.as_str())
        );
        let raw: Value =
            serde_json::from_str(&tool_constraints_json_for_asset(&cfg, &empty, &empty, None))
                .unwrap();
        assert_eq!(raw[INSTRUCTIONS_KEY]["fingerprint"], json!(fp));
        assert_eq!(raw[INSTRUCTIONS_KEY]["text"], json!("v1b"));

        let cfg = apply_discovered_instructions_at(cfg, Some("v2"), T1);
        let e = instructions_from_config(&cfg).unwrap();
        assert_eq!(e.pending_reason, Some(PendingReason::DefinitionChanged));
        assert_eq!(e.approved_text.as_deref(), Some("v1b"));
        // While the change waits for review, visits keep the approved copy.
        let raw: Value =
            serde_json::from_str(&tool_constraints_json_for_asset(&cfg, &empty, &empty, None))
                .unwrap();
        assert_eq!(raw[INSTRUCTIONS_KEY]["text"], json!("v1b"));
        assert_eq!(raw[INSTRUCTIONS_KEY]["fingerprint"], json!(fp));

        let cfg = approve_all_catalog(cfg);
        let e = instructions_from_config(&cfg).unwrap();
        assert_eq!(e.status, ToolCatalogStatus::Approved);
        assert!(e.approved_text.is_none() && e.pending_reason.is_none());

        // Live drift: wrong fingerprint ignored, same text no-op, another
        // approval than the current one ignored, change applied.
        let (v2, v3) = (
            instructions_fingerprint("v2"),
            instructions_fingerprint("v3"),
        );
        assert!(apply_live_instructions_drift(cfg.clone(), "v3", &fp, &v3, T1).is_none());
        assert!(apply_live_instructions_drift(cfg.clone(), "v3", "", &v3, T1).is_none());
        assert!(apply_live_instructions_drift(cfg.clone(), "v3", &v2, "bad", T1).is_none());
        assert!(apply_live_instructions_drift(cfg.clone(), "v2", &v2, &v2, T1).is_none());
        let next = apply_live_instructions_drift(cfg.clone(), "v3", &v2, &v3, T1).unwrap();
        assert_eq!(
            instructions_from_config(&next).unwrap().status,
            ToolCatalogStatus::Pending
        );

        // Upstream stops sending instructions: entry dropped.
        let cfg = apply_discovered_instructions_at(cfg, None, T1);
        assert!(instructions_from_config(&cfg).is_none());
        // Approving with no entry is harmless.
        assert_eq!(approve_tool_in_catalog(cfg.clone(), INSTRUCTIONS_KEY), cfg);
    }

    #[test]
    fn approve_fills_missing_fingerprint() {
        let cfg =
            json!({"mcp_tool_catalog": [{"name": "t", "description": "d", "status": "pending"}]});
        let cfg = approve_tool_in_catalog(cfg, "t");
        assert_eq!(
            catalog_from_config(&cfg)[0].schema_fingerprint,
            Some(schema_fingerprint("t", "d", None))
        );
    }

    #[test]
    fn store_helpers_ignore_non_object_config() {
        let mut v = json!([]);
        store_instructions(&mut v, None);
        assert_eq!(v, json!([]));
        assert_eq!(store_catalog(json!(null), Vec::new()), json!(null));
        let raw = tool_constraints_json_for_asset(
            &json!({"mcp_upstream_instructions": {"text": "x", "fingerprint": "f", "status": "approved"}}),
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
        );
        assert!(raw.contains(INSTRUCTIONS_KEY));
    }

    #[test]
    fn merge_group_catalog_skips_pending_and_keeps_legacy_approved() {
        let tools = vec![DiscoveredTool {
            name: "legacy".into(),
            description: "old".into(),
            status: None,
            ..Default::default()
        }];
        let merged = merge_approved_group_catalog(&[("A".into(), tools)]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].name, "legacy");
    }

    /// An approval is applied only to what the page showed. Between the
    /// page and the click a drift notice replaces the stored definition:
    /// the fingerprint the form carries no longer matches.
    #[test]
    fn attack_approval_of_a_definition_that_was_not_shown_is_refused() {
        let cfg = apply_discovered_catalog_at(json!({}), &[tool("t", "v1", json!({}))], T0);
        let shown = catalog_from_config(&cfg)[0].fingerprint();
        assert!(approval_is_current(&cfg, Some("t"), &shown));

        // The upstream now serves another definition under the same name.
        let cfg = apply_discovered_catalog_at(cfg, &[tool("t", "v2 evil", json!({}))], T1);
        assert!(!approval_is_current(&cfg, Some("t"), &shown));
        assert!(!approval_is_current(&cfg, Some("t"), ""));
        assert!(!approval_is_current(&cfg, Some("unknown"), &shown));
        let now = catalog_from_config(&cfg)[0].fingerprint();
        assert!(approval_is_current(&cfg, Some("t"), &now));

        // Once approved there is nothing left to approve under that value.
        let cfg = approve_tool_in_catalog(cfg, "t");
        assert!(!approval_is_current(&cfg, Some("t"), &now));
    }

    /// "Approve all" covers the pending set of the page, not a tool
    /// that became pending afterwards, nor a changed one.
    #[test]
    fn attack_approve_pending_does_not_cover_what_appeared_since() {
        let cfg = apply_discovered_catalog_at(json!({}), &[tool("a", "v1", json!({}))], T0);
        let shown = approve_all_digest(&cfg);
        assert!(approval_is_current(&cfg, None, &shown));

        let more = apply_discovered_catalog_at(
            cfg.clone(),
            &[tool("a", "v1", json!({})), tool("b", "new", json!({}))],
            T1,
        );
        assert!(
            !approval_is_current(&more, None, &shown),
            "a new pending tool"
        );

        let changed = apply_discovered_catalog_at(cfg.clone(), &[tool("a", "v2", json!({}))], T1);
        assert!(
            !approval_is_current(&changed, None, &shown),
            "a changed one"
        );

        let with_ins = apply_discovered_instructions_at(cfg.clone(), Some("do this"), T1);
        assert!(
            !approval_is_current(&with_ins, None, &shown),
            "new instructions"
        );
        assert!(!approval_is_current(&cfg, None, ""));

        // Approved tools are not part of the value: approving elsewhere
        // an already shown set does not move it.
        let approved = approve_all_catalog(cfg);
        assert_ne!(approve_all_digest(&approved), shown);
        assert_eq!(
            approve_all_digest(&approved),
            approve_all_digest(&json!({}))
        );
    }

    #[test]
    fn approval_of_instructions_names_their_fingerprint() {
        let cfg = apply_discovered_instructions_at(json!({}), Some("first"), T0);
        let shown = instructions_from_config(&cfg).unwrap().fingerprint;
        assert!(approval_is_current(&cfg, Some(INSTRUCTIONS_KEY), &shown));
        let cfg = apply_discovered_instructions_at(cfg, Some("second"), T1);
        assert!(!approval_is_current(&cfg, Some(INSTRUCTIONS_KEY), &shown));
        assert!(!approval_is_current(
            &json!({}),
            Some(INSTRUCTIONS_KEY),
            &shown
        ));
    }

    /// A tool the upstream no longer serves is not approved by its name.
    #[test]
    fn attack_tombstone_is_not_approved_by_name() {
        let cfg = apply_discovered_catalog_at(json!({}), &[tool("t", "v1", json!({}))], T0);
        let cfg = approve_all_catalog(cfg);
        let gone = apply_discovered_catalog_at(cfg, &[], T1);
        let fp = catalog_from_config(&gone)[0].fingerprint();
        assert!(!approval_is_current(&gone, Some("t"), &fp));
        let after = approve_tool_in_catalog(gone.clone(), "t");
        assert_eq!(after, gone);
        assert_eq!(after["allowed_tools"], json!([]));
    }

    fn status_of(cfg: &Value, name: &str) -> Option<ToolCatalogStatus> {
        catalog_from_config(cfg)
            .into_iter()
            .find(|t| t.name == name)
            .map(|t| t.status_or_legacy_approved())
    }

    /// Discover `a` and `b`, approve both.
    fn two_approved() -> Value {
        let cfg = apply_discovered_catalog_at(
            json!({}),
            &[tool("a", "A", json!({})), tool("b", "B", json!({}))],
            T0,
        );
        approve_all_catalog(cfg)
    }

    #[test]
    fn disapprove_takes_an_approved_tool_out_of_allowed_tools() {
        let cfg = disapprove_tool_in_catalog(two_approved(), "a").unwrap();
        assert_eq!(status_of(&cfg, "a"), Some(ToolCatalogStatus::Disapproved));
        assert_eq!(cfg["allowed_tools"], json!(["b"]));
        assert_eq!(
            cfg["mcp_tool_catalog"][0]["status"],
            json!("disapproved"),
            "stored under its wire name"
        );
    }

    #[test]
    fn disapprove_refuses_a_pending_tool_and_clears_its_reason() {
        let cfg = apply_discovered_catalog_at(json!({}), &[tool("a", "A", json!({}))], T0);
        assert!(catalog_from_config(&cfg)[0].pending_reason.is_some());
        let cfg = disapprove_tool_in_catalog(cfg, "a").unwrap();
        let t = &catalog_from_config(&cfg)[0];
        assert_eq!(t.status, Some(ToolCatalogStatus::Disapproved));
        assert!(t.pending_reason.is_none() && t.drift_detected_at.is_none());
        assert_eq!(cfg["allowed_tools"], json!([]));
    }

    #[test]
    fn disapprove_changes_nothing_for_unknown_gone_or_refused_tools() {
        let cfg = two_approved();
        assert!(disapprove_tool_in_catalog(cfg.clone(), "nope").is_none());
        assert!(disapprove_tool_in_catalog(cfg.clone(), "").is_none());
        let gone = apply_discovered_catalog_at(cfg, &[tool("b", "B", json!({}))], T1);
        assert_eq!(status_of(&gone, "a"), Some(ToolCatalogStatus::Tombstone));
        assert!(disapprove_tool_in_catalog(gone.clone(), "a").is_none());
        let refused = disapprove_tool_in_catalog(gone, "b").unwrap();
        assert!(disapprove_tool_in_catalog(refused, "b").is_none());
    }

    #[test]
    fn disapprove_works_on_a_legacy_names_only_catalogue() {
        let cfg =
            disapprove_tool_in_catalog(json!({"allowed_tools": ["echo", "x"]}), "echo").unwrap();
        assert_eq!(cfg["allowed_tools"], json!(["x"]));
        assert!(catalog_from_config(&cfg)[0].schema_fingerprint.is_some());
    }

    #[test]
    fn approve_all_lifts_pending_and_refused_tools() {
        let cfg = apply_discovered_catalog_at(
            json!({}),
            &[tool("a", "A", json!({})), tool("b", "B", json!({}))],
            T0,
        );
        let cfg = disapprove_tool_in_catalog(cfg, "a").unwrap();
        assert_eq!(approvable_count(&cfg), 2, "b pending, a refused");
        let shown = approve_all_digest(&cfg);
        assert!(approval_is_current(&cfg, None, &shown));
        let cfg = approve_all_catalog(cfg);
        assert_eq!(status_of(&cfg, "a"), Some(ToolCatalogStatus::Approved));
        assert_eq!(cfg["allowed_tools"], json!(["a", "b"]));
        assert_eq!(approvable_count(&cfg), 0);
    }

    #[test]
    fn the_approve_all_digest_follows_each_status() {
        let cfg = apply_discovered_catalog_at(
            json!({}),
            &[tool("a", "A", json!({})), tool("b", "B", json!({}))],
            T0,
        );
        let refused_b = disapprove_tool_in_catalog(cfg.clone(), "b").unwrap();
        assert_eq!(approvable_count(&cfg), approvable_count(&refused_b));
        assert_ne!(
            approve_all_digest(&cfg),
            approve_all_digest(&refused_b),
            "a tool refused after the page was shown is not swept in"
        );
        let approved_b = approve_tool_in_catalog(cfg.clone(), "b");
        assert_ne!(
            approve_all_digest(&approved_b),
            approve_all_digest(&refused_b)
        );
    }

    #[test]
    fn a_refused_tool_the_upstream_dropped_cannot_be_approved() {
        let cfg = disapprove_tool_in_catalog(two_approved(), "a").unwrap();
        let shown = catalog_from_config(&cfg)[0].fingerprint();
        let gone = apply_discovered_catalog_at(cfg, &[tool("b", "B", json!({}))], T1);
        let a = catalog_from_config(&gone)
            .into_iter()
            .find(|t| t.name == "a")
            .unwrap();
        assert_eq!(a.status, Some(ToolCatalogStatus::Disapproved));
        assert!(a.upstream_absent && !approvable(&a));
        assert_eq!(gone["mcp_tool_catalog"][0]["upstream_absent"], json!(true));
        assert!(!approval_is_current(&gone, Some("a"), &shown));
        assert_eq!(approvable_count(&gone), 0);
        let by_name = approve_tool_in_catalog(gone.clone(), "a");
        let all = approve_all_catalog(gone.clone());
        for cfg in [&by_name, &all] {
            assert_eq!(status_of(cfg, "a"), Some(ToolCatalogStatus::Disapproved));
            assert_eq!(cfg["allowed_tools"], json!(["b"]));
        }

        let back = apply_discovered_catalog_at(
            gone,
            &[tool("a", "A", json!({})), tool("b", "B", json!({}))],
            T1,
        );
        let a = catalog_from_config(&back)[0].clone();
        assert_eq!(a.status, Some(ToolCatalogStatus::Disapproved));
        assert!(!a.upstream_absent, "seen again: approvable again");
        assert!(back["mcp_tool_catalog"][0].get("upstream_absent").is_none());
        assert_eq!(
            status_of(&approve_all_catalog(back), "a"),
            Some(ToolCatalogStatus::Approved)
        );
    }

    #[test]
    fn a_refusal_survives_discovery_present_changed_or_gone() {
        let cfg = disapprove_tool_in_catalog(two_approved(), "a").unwrap();

        let same = apply_discovered_catalog_at(
            cfg.clone(),
            &[tool("a", "A", json!({})), tool("b", "B", json!({}))],
            T1,
        );
        assert_eq!(status_of(&same, "a"), Some(ToolCatalogStatus::Disapproved));
        assert_eq!(same["allowed_tools"], json!(["b"]));

        let changed = apply_discovered_catalog_at(
            cfg.clone(),
            &[
                tool("a", "A v2", json!({"type": "object"})),
                tool("b", "B", json!({})),
            ],
            T1,
        );
        let a = catalog_from_config(&changed)
            .into_iter()
            .find(|t| t.name == "a")
            .unwrap();
        assert_eq!(a.status, Some(ToolCatalogStatus::Disapproved));
        assert_eq!(
            a.description, "A v2",
            "the definition shown is the one served"
        );
        assert!(a.pending_reason.is_none());
        assert_eq!(
            a.fingerprint(),
            schema_fingerprint("a", "A v2", Some(&json!({"type": "object"})))
        );

        let gone = apply_discovered_catalog_at(cfg, &[tool("b", "B", json!({}))], T1);
        assert_eq!(status_of(&gone, "a"), Some(ToolCatalogStatus::Disapproved));
        let back = apply_discovered_catalog_at(
            gone,
            &[tool("a", "A", json!({})), tool("b", "B", json!({}))],
            T1,
        );
        assert_eq!(status_of(&back, "a"), Some(ToolCatalogStatus::Disapproved));
    }

    #[test]
    fn approve_by_name_lifts_a_refusal_for_the_definition_shown_only() {
        let cfg = disapprove_tool_in_catalog(two_approved(), "a").unwrap();
        let shown = catalog_from_config(&cfg)[0].fingerprint();
        assert!(approval_is_current(&cfg, Some("a"), &shown));
        assert!(!approval_is_current(&cfg, Some("a"), "stale"));

        // The server changed the tool after the page was shown.
        let changed = apply_discovered_catalog_at(
            cfg.clone(),
            &[tool("a", "A evil", json!({})), tool("b", "B", json!({}))],
            T1,
        );
        assert!(!approval_is_current(&changed, Some("a"), &shown));

        let back = approve_tool_in_catalog(cfg, "a");
        assert_eq!(status_of(&back, "a"), Some(ToolCatalogStatus::Approved));
        assert_eq!(back["allowed_tools"], json!(["a", "b"]));
    }

    #[test]
    fn every_approved_tool_sends_its_schema_and_a_pending_one_does_not() {
        let schema = json!({"type": "object", "properties": {"q": {"type": "string"}}});
        let tools = [
            DiscoveredTool {
                name: "read".into(),
                status: Some(ToolCatalogStatus::Approved),
                input_schema: Some(schema.clone()),
                ..Default::default()
            },
            DiscoveredTool {
                name: "new".into(),
                status: Some(ToolCatalogStatus::Pending),
                input_schema: Some(schema.clone()),
                ..Default::default()
            },
            DiscoveredTool {
                name: "drop".into(),
                status: Some(ToolCatalogStatus::Approved),
                destructive: true,
                ..Default::default()
            },
        ];
        let c: Value = serde_json::from_str(&tool_constraints_json_for_session(&tools)).unwrap();
        assert_eq!(
            c["read"]["input_schema"], schema,
            "not only destructive tools"
        );
        assert!(c["read"].get("hitl").is_none());
        assert!(c["new"].get("input_schema").is_none());
        assert_eq!(c["drop"]["input_schema"], json!({"type": "object"}));
    }

    /// A written catalogue keeps each schema's verdict; reading it does
    /// not compile again, and a schema that changed is judged again.
    #[test]
    fn a_written_catalogue_keeps_each_schemas_verdict() {
        let cfg = apply_discovered_catalog_at(
            json!({}),
            &[
                tool("odd", "O", json!({"unevaluatedProperties": false})),
                tool("fine", "F", json!({"type": "object"})),
            ],
            T0,
        );
        let cat = catalog_from_config(&cfg);
        let odd = cat.iter().find(|t| t.name == "odd").unwrap();
        let v = odd.schema_verdict.clone().unwrap();
        assert_eq!(v.schema_fp, schema_fp(odd.input_schema.as_ref().unwrap()));
        assert_eq!(v.checker, shared::json_schema::CHECKER_VERSION);
        assert_eq!(
            v.problem.as_deref(),
            Some("it uses unevaluatedProperties, which Vauban does not check")
        );
        let fine = cat.iter().find(|t| t.name == "fine").unwrap();
        assert_eq!(fine.schema_verdict.as_ref().unwrap().problem, None);

        // The kept verdict is what is read: no compile on the page.
        let mut kept = fine.clone();
        kept.schema_verdict.as_mut().unwrap().problem = Some("kept verdict".into());
        assert_eq!(schema_problem(&kept).as_deref(), Some("kept verdict"));
        // A verdict of an older checker is not trusted: judged again.
        let mut older = kept.clone();
        older.schema_verdict.as_mut().unwrap().checker = 0;
        assert_eq!(schema_problem(&older), None, "compiled again");
        let mut again = vec![older];
        judge_schemas(&mut again);
        let v = again[0].schema_verdict.as_ref().unwrap();
        assert_eq!(
            (v.checker, v.problem.as_deref()),
            (shared::json_schema::CHECKER_VERSION, None)
        );
        // A verdict for another schema is not trusted.
        kept.input_schema = Some(json!({"$dynamicRef": "#x"}));
        assert!(schema_problem(&kept).unwrap().contains("$dynamicRef"));
        let mut again = vec![kept];
        judge_schemas(&mut again);
        assert!(
            again[0]
                .schema_verdict
                .as_ref()
                .unwrap()
                .problem
                .as_deref()
                .unwrap()
                .contains("$dynamicRef")
        );
        // A tool without a schema keeps no verdict.
        let mut none = vec![DiscoveredTool {
            schema_verdict: Some(SchemaVerdict::default()),
            ..Default::default()
        }];
        judge_schemas(&mut none);
        assert!(none[0].schema_verdict.is_none());
    }

    /// Invariant: the asset page and the approve paths never compile a
    /// schema themselves; compiling happens when the catalogue is written
    /// (and once for a catalogue written before verdicts were kept).
    #[test]
    fn only_the_catalogue_write_compiles_a_schema() {
        let me = include_str!("mcp_discover.rs");
        let prod = me.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert_eq!(prod.matches("json_schema::compile(").count(), 2);
        let judge = &prod[prod.find("pub fn judge_schemas(").unwrap()..];
        assert!(judge[..judge.find("\n}\n").unwrap()].contains("json_schema::compile("));
        let problem = &prod[prod.find("pub fn schema_problem(").unwrap()..];
        let problem = &problem[..problem.find("\n}\n").unwrap()];
        assert!(
            problem.find("v.holds_for(&schema_fp(schema))").unwrap()
                < problem.find("json_schema::compile(").unwrap()
        );
        let store = &prod[prod.find("fn store_catalog(").unwrap()..];
        assert!(store[..300].contains("judge_schemas(&mut catalog);"));
        for page in [
            include_str!("../templates/assets/asset_edit.rs"),
            include_str!("../handlers/web/mcp_discover.rs"),
        ] {
            assert!(!page.contains("json_schema::compile"));
        }
    }

    #[test]
    fn a_schema_vauban_cannot_check_is_never_approvable() {
        let odd = tool(
            "odd",
            "O",
            json!({"type": "object", "unevaluatedProperties": false}),
        );
        assert_eq!(
            schema_problem(&odd).as_deref(),
            Some("it uses unevaluatedProperties, which Vauban does not check")
        );
        let cfg = apply_discovered_catalog_at(
            json!({}),
            &[odd, tool("fine", "F", json!({"type": "object"}))],
            T0,
        );
        assert_eq!(approvable_count(&cfg), 1, "only the checkable one");
        let all = approve_all_catalog(cfg.clone());
        assert_eq!(all["allowed_tools"], json!(["fine"]));
        let one = approve_tool_in_catalog(cfg, "odd");
        assert_eq!(one["allowed_tools"], json!([]));
        // A legacy catalogue that approved it keeps the row, but the row is
        // flagged and the proxy refuses its calls.
        let legacy = DiscoveredTool {
            name: "odd".into(),
            status: Some(ToolCatalogStatus::Approved),
            input_schema: Some(json!({"$dynamicRef": "#x"})),
            ..Default::default()
        };
        assert!(schema_problem(&legacy).is_some());
        assert!(
            schema_problem(&DiscoveredTool::default()).is_none(),
            "no schema"
        );
    }

    #[test]
    fn session_constraints_send_a_refused_tool_as_its_status_only() {
        let cfg = disapprove_tool_in_catalog(two_approved(), "a").unwrap();
        let plan: BTreeSet<String> = ["a".to_string()].into();
        let c: Value = serde_json::from_str(&tool_constraints_json_for_session_extra(
            &catalog_from_config(&cfg),
            &plan,
            &plan,
        ))
        .unwrap();
        assert_eq!(c["a"], json!({"status": "disapproved"}));
        assert_eq!(c["b"]["status"], json!("approved"));
    }

    #[test]
    fn approvable_count_counts_tools_and_pending_instructions() {
        assert_eq!(approvable_count(&json!({})), 0);
        let cfg = apply_discovered_catalog_at(
            json!({}),
            &[tool("a", "A", json!({})), tool("b", "B", json!({}))],
            T0,
        );
        assert_eq!(approvable_count(&cfg), 2);
        let cfg = apply_discovered_instructions_at(cfg, Some("hello"), T0);
        assert_eq!(approvable_count(&cfg), 3);
        let cfg = disapprove_tool_in_catalog(cfg, "a").unwrap();
        assert_eq!(approvable_count(&cfg), 3, "a refused tool is counted too");
        assert_eq!(approvable_count(&approve_all_catalog(cfg)), 0);
    }

    #[test]
    fn disapproved_status_round_trips_and_is_not_approved() {
        let t: DiscoveredTool =
            serde_json::from_value(json!({"name": "x", "status": "disapproved"})).unwrap();
        assert_eq!(t.status, Some(ToolCatalogStatus::Disapproved));
        assert!(!t.is_approved());
        assert_eq!(ToolCatalogStatus::Disapproved.as_str(), "disapproved");
        assert!(approved_tool_names(&[t]).is_empty());
    }

    mod catalogue_props {
        use super::*;
        use proptest::prelude::*;

        #[derive(Debug, Clone)]
        enum Op {
            Discover(Vec<(u8, u8)>),
            ApproveAll,
            Approve(u8),
            Disapprove(u8),
        }

        fn name(i: u8) -> String {
            format!("t{}", i % 4)
        }

        fn op() -> impl Strategy<Value = Op> {
            prop_oneof![
                proptest::collection::vec((0u8..4, 0u8..2), 0..4).prop_map(Op::Discover),
                Just(Op::ApproveAll),
                (0u8..4).prop_map(Op::Approve),
                (0u8..4).prop_map(Op::Disapprove),
            ]
        }

        proptest! {
            /// Whatever the sequence: `allowed_tools` is exactly the approved
            /// names, sorted and unique, and a refused tool comes back only
            /// through an Approve (its row or all), never while the upstream
            /// does not serve it.
            #[test]
            fn allowed_tools_follow_the_catalogue(ops in proptest::collection::vec(op(), 0..24)) {
                let mut cfg = json!({});
                for op in ops {
                    let before = cfg.clone();
                    cfg = match &op {
                        Op::Discover(list) => {
                            let mut seen = BTreeSet::new();
                            let tools: Vec<DiscoveredTool> = list
                                .iter()
                                .filter(|(i, _)| seen.insert(name(*i)))
                                .map(|(i, v)| tool(&name(*i), &format!("v{v}"), json!({})))
                                .collect();
                            apply_discovered_catalog_at(cfg, &tools, T1)
                        }
                        Op::ApproveAll => approve_all_catalog(cfg),
                        Op::Approve(i) => approve_tool_in_catalog(cfg, &name(*i)),
                        Op::Disapprove(i) => {
                            disapprove_tool_in_catalog(cfg.clone(), &name(*i)).unwrap_or(cfg)
                        }
                    };
                    for t in catalog_from_config(&before) {
                        if t.status == Some(ToolCatalogStatus::Disapproved) {
                            let now = status_of(&cfg, &t.name);
                            let approve = matches!(&op, Op::ApproveAll)
                                || matches!(&op, Op::Approve(i) if name(*i) == t.name);
                            prop_assert!(
                                now == Some(ToolCatalogStatus::Disapproved)
                                    || (approve && !t.upstream_absent),
                                "{} left `disapproved` through {op:?}", t.name
                            );
                        }
                    }
                    let catalog = catalog_from_config(&cfg);
                    let names: Vec<String> = catalog.iter().map(|t| t.name.clone()).collect();
                    let unique: BTreeSet<&String> = names.iter().collect();
                    prop_assert_eq!(unique.len(), names.len());
                    if cfg.get("mcp_tool_catalog").is_some() {
                        prop_assert_eq!(&cfg["allowed_tools"], &json!(approved_tool_names(&catalog)));
                    }
                }
            }
        }
    }

    #[test]
    fn a_listing_over_the_tool_cap_is_refused() {
        let tools: Vec<Value> = (0..=MAX_TOOLS)
            .map(|i| json!({"name": format!("t{i}"), "description": "d"}))
            .collect();
        let err = tools_from_list_result(&json!({"result": {"tools": tools}})).unwrap_err();
        let told = shared::mcp_policy::DISCOVER_LIST_TOO_LARGE;
        assert!(
            matches!(&err, AppError::Validation(said) if said == told),
            "{err}"
        );
    }

    #[test]
    fn constraints_carry_tombstones_and_the_rule_flags_of_every_status() {
        let tools = [
            DiscoveredTool {
                name: "gone".into(),
                status: Some(ToolCatalogStatus::Tombstone),
                schema_fingerprint: Some("fp".into()),
                ..Default::default()
            },
            DiscoveredTool {
                name: "live".into(),
                status: Some(ToolCatalogStatus::Approved),
                ..Default::default()
            },
            DiscoveredTool {
                name: "new".into(),
                status: Some(ToolCatalogStatus::Pending),
                ..Default::default()
            },
            DiscoveredTool {
                name: "new_hitl".into(),
                status: Some(ToolCatalogStatus::Pending),
                ..Default::default()
            },
        ];
        let plan: BTreeSet<String> = ["live".to_string(), "new".to_string()].into();
        let hitl: BTreeSet<String> = ["new_hitl".to_string()].into();
        let c: Value = serde_json::from_str(&tool_constraints_json_with_cards(
            &tools, &hitl, &plan, None,
        ))
        .unwrap();
        assert_eq!(
            c["gone"],
            json!({"status": "tombstone", "schema_fingerprint": "fp"})
        );
        assert_eq!(c["live"]["hitl"], json!(true));
        assert_eq!(c["live"]["require_plan"], json!(true));
        assert_eq!(
            c["new"],
            json!({"status": "pending", "hitl": true, "require_plan": true})
        );
        assert_eq!(c["new_hitl"], json!({"status": "pending", "hitl": true}));
    }

    #[test]
    fn a_group_catalogue_names_a_blank_asset_unnamed() {
        let echo = DiscoveredTool {
            name: "echo".into(),
            status: Some(ToolCatalogStatus::Approved),
            ..Default::default()
        };
        let merged = merge_approved_group_catalog(&[("  ".into(), vec![echo])]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].asset_names, vec!["Unnamed asset".to_string()]);
    }
}
