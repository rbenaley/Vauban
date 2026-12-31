/// VAUBAN Web - Asset edit template.
use askama::Template;

use crate::services::mcp_discover::{
    CHANGED_DESCRIPTION, CHANGED_EXTRAS, CHANGED_INPUT_SCHEMA, DiscoveredTool, INSTRUCTIONS_KEY,
    PendingReason, UpstreamInstructionsEntry, schema_problem,
};
use shared::mcp_args_view::{holds_hidden, visible};

use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};

/// RFC 3339 timestamp in the browser timezone; raw text if unparsable.
fn display_time(rfc3339: Option<&str>, tz: chrono_tz::Tz) -> String {
    match rfc3339 {
        Some(s) => chrono::DateTime::parse_from_rfc3339(s)
            .map(|t| crate::utils::format_local(t.with_timezone(&chrono::Utc), tz))
            .unwrap_or_else(|_| s.to_string()),
        None => "an unknown date".to_string(),
    }
}

fn pending_message(
    reason: Option<PendingReason>,
    at: Option<&str>,
    fields: &[&str],
    tz: chrono_tz::Tz,
) -> String {
    let at = display_time(at, tz);
    match reason {
        Some(PendingReason::DefinitionChanged) if fields.is_empty() => format!(
            "Definition changed on the upstream server on {at}. Review the change before approving again."
        ),
        Some(PendingReason::DefinitionChanged) => format!(
            "Definition changed on the upstream server on {at} ({}). Review the change before approving again.",
            fields.join(", ")
        ),
        _ => format!("New on the upstream server since {at}. Review it before approving."),
    }
}

/// One catalogue row of the "Discovered tools" panel.
#[derive(Debug, Clone, Default)]
pub struct McpToolRow {
    pub name: String,
    /// Fingerprint of the definition shown; the Approve form sends it back.
    pub fingerprint: String,
    pub description: String,
    pub status: String,
    pub hitl: bool,
    /// Reason shown next to the pending badge.
    pub pending_message: Option<String>,
    /// Before/after shown under "View change" (definition_changed only).
    pub approved_description: Option<String>,
    pub schema_changed: bool,
    pub approved_schema: String,
    pub current_schema: String,
    /// Refused, and the last discovery did not see it: no Approve offered.
    pub upstream_absent: bool,
    /// Why the tool can never be approved (its name breaks the rule).
    pub unapprovable: Option<String>,
    /// Why Vauban cannot check its input schema: never approvable.
    pub schema_unverifiable: Option<String>,
    /// The input schema uses the `format` keyword, which JSON Schema makes
    /// an annotation: Vauban does not check it, the page says so.
    pub format_not_enforced: bool,
    /// Whether the row offers Approve: the same rule the POST applies
    /// (`mcp_discover::approvable`), so the page never offers what the
    /// server refuses.
    pub approvable: bool,
    /// Approved before Vauban read extras, and the server serves some:
    /// agents do not see them until an Approve covers them.
    pub extras_pending: bool,
    /// The extras the server serves (title, annotations, output schema),
    /// pretty JSON; empty when none.
    pub extras: String,
    /// Before/after of the extras under "View change".
    pub extras_changed: bool,
    pub approved_extras: String,
    /// The definition holds characters a page does not draw: they are
    /// written as codes, and the page says so.
    pub hidden_characters: bool,
}

impl McpToolRow {
    pub fn from_tool(t: &DiscoveredTool, tz: chrono_tz::Tz) -> Self {
        let status = t.status_or_legacy_approved().as_str().to_string();
        let pending = status == "pending";
        let changed = pending && t.pending_reason == Some(PendingReason::DefinitionChanged);
        let fields: Vec<&str> = t
            .changed_fields
            .iter()
            .map(|f| match f.as_str() {
                CHANGED_DESCRIPTION => "description",
                CHANGED_INPUT_SCHEMA => "input schema",
                CHANGED_EXTRAS => "title, annotations or output schema",
                other => other,
            })
            .collect();
        let pretty = |v: Option<&serde_json::Value>| {
            v.map(|v| visible(&serde_json::to_string_pretty(v).unwrap_or_default()))
                .unwrap_or_else(|| "(none)".to_string())
        };
        Self {
            name: t.name.clone(),
            // The whole card the page shows: the Approve form sends it back.
            fingerprint: t.approval_fingerprint(),
            description: visible(&t.description),
            status,
            hitl: t.hitl,
            pending_message: pending.then(|| {
                pending_message(
                    t.pending_reason,
                    t.drift_detected_at.as_deref(),
                    &fields,
                    tz,
                )
            }),
            approved_description: changed
                .then(|| visible(t.approved_description.as_deref().unwrap_or_default())),
            schema_changed: changed && t.changed_fields.iter().any(|f| f == CHANGED_INPUT_SCHEMA),
            approved_schema: pretty(t.approved_input_schema.as_ref()),
            current_schema: pretty(t.input_schema.as_ref()),
            upstream_absent: t.upstream_absent,
            unapprovable: t.unapprovable.clone(),
            schema_unverifiable: schema_problem(t),
            format_not_enforced: t.input_schema.as_ref().is_some_and(schema_uses_format),
            approvable: crate::services::mcp_discover::approvable(t),
            extras_pending: t.extras_pending(),
            extras: t
                .extras
                .as_ref()
                .map(|v| visible(&serde_json::to_string_pretty(v).unwrap_or_default()))
                .unwrap_or_default(),
            extras_changed: changed && t.changed_fields.iter().any(|f| f == CHANGED_EXTRAS),
            approved_extras: pretty(t.approved_extras.as_ref()),
            hidden_characters: holds_hidden(&t.description)
                || [&t.input_schema, &t.extras]
                    .into_iter()
                    .flatten()
                    .any(|v| holds_hidden(&v.to_string())),
        }
    }
}

/// Whether a JSON Schema uses the `format` keyword anywhere (a property
/// merely named `format`, or data under `enum`/`const`/`default`/
/// `examples`, does not count). The validator's own list of unenforced
/// annotations decides, so the page and the checker never disagree.
pub fn schema_uses_format(schema: &serde_json::Value) -> bool {
    shared::json_schema::unenforced_annotations(schema)
        .iter()
        .any(|path| path.ends_with("/format"))
}

/// Upstream `initialize.instructions` row of the panel.
#[derive(Debug, Clone, Default)]
pub struct McpInstructionsRow {
    /// `approve-mcp-tools` `tool_name` value for this row.
    pub approve_key: String,
    /// Fingerprint of the text shown; the Approve form sends it back.
    pub fingerprint: String,
    pub status: String,
    pub text: String,
    pub pending_message: Option<String>,
    pub approved_text: Option<String>,
    /// Its Approve button is there.
    pub approvable: bool,
    /// As [`McpToolRow::hidden_characters`].
    pub hidden_characters: bool,
}

impl McpInstructionsRow {
    pub fn from_entry(e: &UpstreamInstructionsEntry, tz: chrono_tz::Tz) -> Self {
        let status = e.status.as_str().to_string();
        let pending = status == "pending";
        let changed = pending && e.pending_reason == Some(PendingReason::DefinitionChanged);
        Self {
            approve_key: INSTRUCTIONS_KEY.to_string(),
            fingerprint: e.fingerprint.clone(),
            approvable: e.approvable(),
            hidden_characters: holds_hidden(&e.text),
            status,
            text: visible(&e.text),
            pending_message: pending.then(|| {
                pending_message(
                    e.pending_reason,
                    e.drift_detected_at.as_deref(),
                    if changed { &["instructions"] } else { &[] },
                    tz,
                )
            }),
            approved_text: changed.then(|| visible(e.approved_text.as_deref().unwrap_or_default())),
        }
    }
}

/// Asset data for editing.
#[derive(Debug, Clone)]
pub struct AssetEdit {
    pub uuid: String,
    pub name: String,
    pub hostname: String,
    pub port: i32,
    pub asset_type: String,
    /// True when the row is an IACS applicative variant.
    pub is_iacs: bool,
    /// Compact 3-char label used by the square header tile so the
    /// long IACS variants ("iacs_modbus", ...) do not overflow the
    /// `h-10 w-10` square (see `AssetType::badge_label`).
    pub badge_label: String,
    pub status: String,
    pub description: Option<String>,
    // SSH credentials extracted from connection_config.
    //
    // Note: secret values (password, private key, passphrase) are
    // intentionally NOT exposed to the template. Surfacing the stored
    // ciphertext into a `<input type="password">` would (a) leak it
    // into browser DOM/autofill/history and (b) confuse operators with
    // a 200+ dot field that has nothing to do with their original
    // password length. We only expose presence booleans so the form
    // can render "Leave blank to keep current ..." hints when an
    // existing secret is on file.
    pub ssh_username: String,
    pub ssh_auth_type: String,
    pub has_password: bool,
    pub has_private_key: bool,
    pub has_passphrase: bool,
    /// SSH key source: `generated` | `existing` (empty when not an
    /// `ssh_key` asset). Drives which edit-form block is shown.
    pub ssh_key_source: String,
    /// Stored OpenSSH public key (clear text, the ONLY key half ever
    /// shown back to the UI). `None` when no key pair is on file.
    pub ssh_public_key: Option<String>,
    /// True when the generated public key has already been pushed to the
    /// target (UX state of the "Push public key" button).
    pub ssh_pubkey_pushed: bool,
    /// SSH host key fingerprint (read-only, from connection_config).
    pub ssh_host_key_fingerprint: Option<String>,
    /// VAU-001: pinned RDP server-certificate fingerprint (read-only, from
    /// connection_config). `None` when no certificate has been pinned yet.
    pub rdp_server_cert_fingerprint: Option<String>,
    /// Windows AD domain extracted from connection_config (RDP only).
    pub rdp_domain: String,
    /// NLA auth mode (`ntlm` | `kerberos_restricted_admin` | `kerberos` | `kerberos_remote_guard`) extracted from
    /// connection_config (RDP only), normalised to the closed set.
    pub rdp_auth_mode: String,
    /// MCP upstream SPKI pin (`mcp_upstream_tls_spki`, MCP only).
    pub mcp_tls_spki: Option<String>,
    /// Stored hop-2 transport (`direct` | `tunnel`, MCP only).
    pub mcp_transport: String,
    /// Whether the upstream is told who is behind each visit (MCP only).
    pub mcp_forward_identity: bool,
    /// The version of the MCP server this page shows, sent back with the
    /// form; `None` for any other asset.
    pub version: Option<String>,
    /// The public key the upstream verifies `X-Vauban-Identity` with
    /// (base64url, ML-DSA-65 then Ed25519), once the asset has its pair
    /// (MCP only).
    pub mcp_identity_public_key: Option<String>,
    /// Its SHA-256 fingerprint, the one the audit log keeps.
    pub mcp_identity_fingerprint: Option<String>,
    /// TOFU catalogue rows (MCP only).
    pub mcp_tools: Vec<McpToolRow>,
    /// Pinned upstream instructions (MCP only, when the upstream sends any).
    pub mcp_instructions: Option<McpInstructionsRow>,
    /// What "Approve all" would approve on this page
    /// (`mcp_discover::approve_all_digest`); that form sends it back.
    pub mcp_approve_all_digest: String,
    /// How many items "Approve all" covers (`mcp_discover::approvable_count`).
    /// The button is hidden at zero.
    pub mcp_approve_all_count: usize,
    /// Route of a SQL asset, `None` for every other type.
    pub sql_route: Option<SqlRouteEdit>,
}

/// The stored route of a SQL asset, as the edit form shows it. The
/// form sends it back whole: what it shows unchanged is kept.
#[derive(Debug, Clone, Default)]
pub struct SqlRouteEdit {
    /// `direct_tls`, `ssh_tls` or `ssh_loopback`; empty when the stored
    /// columns are not a route and one must be chosen again.
    pub mode: String,
    /// UUID of the gateway asset, empty on a direct route.
    pub gateway_uuid: String,
    pub tls_server_name: String,
    /// Private CA, PEM. A certificate is public: it is shown.
    pub tls_ca_pem: String,
    pub tls_cert_pin: String,
    pub database: String,
    /// Revision of the route, shown read-only.
    pub revision: i32,
}

#[derive(Template)]
#[template(path = "assets/asset_edit.html")]
pub struct AssetEditTemplate {
    pub title: String,
    pub user: Option<UserContext>,
    pub vauban: VaubanConfig,
    pub messages: Vec<FlashMessage>,
    pub language_code: String,
    pub sidebar_content:
        Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    pub header_user: Option<crate::templates::base::UserContext>,
    pub asset: AssetEdit,
    /// Industrial protocol choices for IACS asset edit (five variants).
    pub iacs_asset_types: Vec<(String, String)>,
    /// `[rdp] ntlm_policy = "deny"`: the NTLM option is disabled.
    pub ntlm_denied: bool,
    /// `[rdp] remote_guard_outbound_identity = "allow"`: shown, read-only,
    /// next to the Remote Credential Guard mode. The forms cannot change
    /// it: it is a bastion-wide setting the RDP proxy applies.
    pub remote_guard_outbound_identity_allowed: bool,
    /// SSH assets a SQL asset may use as its gateway, `(uuid, name)`.
    pub sql_gateways: Vec<(String, String)>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::asset::AssetType;

    fn create_test_asset_edit() -> AssetEdit {
        AssetEdit {
            uuid: "asset-uuid-123".to_string(),
            name: "Production Server".to_string(),
            hostname: "prod-01.example.com".to_string(),
            port: 22,
            asset_type: "ssh".to_string(),
            is_iacs: false,
            badge_label: "SSH".to_string(),
            status: "online".to_string(),
            description: Some("Main production server".to_string()),
            ssh_username: "root".to_string(),
            ssh_auth_type: "password".to_string(),
            has_password: false,
            has_private_key: false,
            has_passphrase: false,
            ssh_key_source: String::new(),
            ssh_public_key: None,
            ssh_pubkey_pushed: false,
            ssh_host_key_fingerprint: None,
            rdp_server_cert_fingerprint: None,
            rdp_domain: String::new(),
            rdp_auth_mode: "ntlm".to_string(),
            mcp_tls_spki: None,
            mcp_transport: "direct".to_string(),
            mcp_forward_identity: false,
            version: None,
            mcp_identity_public_key: None,
            mcp_identity_fingerprint: None,
            mcp_tools: Vec::new(),
            mcp_instructions: None,
            mcp_approve_all_digest: String::new(),
            mcp_approve_all_count: 0,
            sql_route: None,
        }
    }

    fn create_test_vauban_config() -> VaubanConfig {
        VaubanConfig {
            brand_name: "VAUBAN".to_string(),
            brand_logo: None,
            theme: "dark".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn test_asset_edit_creation() {
        let asset = create_test_asset_edit();
        assert_eq!(asset.name, "Production Server");
        assert_eq!(asset.hostname, "prod-01.example.com");
        assert_eq!(asset.port, 22);
    }

    #[test]
    fn test_asset_edit_without_description() {
        let mut asset = create_test_asset_edit();
        asset.description = None;
        assert!(asset.description.is_none());
    }

    #[test]
    fn test_asset_edit_clone() {
        let asset = create_test_asset_edit();
        let cloned = asset.clone();
        assert_eq!(asset.uuid, cloned.uuid);
        assert_eq!(asset.name, cloned.name);
        assert_eq!(asset.hostname, cloned.hostname);
    }

    #[test]
    fn test_asset_edit_debug() {
        let asset = create_test_asset_edit();
        let debug_str = format!("{:?}", asset);
        assert!(debug_str.contains("Production Server"));
        assert!(debug_str.contains("ssh"));
    }

    #[test]
    fn test_asset_edit_template_creation() {
        let template = AssetEditTemplate {
            title: "Edit Asset".to_string(),
            user: None,
            vauban: create_test_vauban_config(),
            messages: Vec::new(),
            language_code: "en".to_string(),
            sidebar_content: None,
            header_user: None,
            asset: create_test_asset_edit(),
            iacs_asset_types: AssetType::iacs_select_options(),
            ntlm_denied: false,
            remote_guard_outbound_identity_allowed: false,
            sql_gateways: Vec::new(),
        };
        assert_eq!(template.title, "Edit Asset");
        assert_eq!(template.asset.name, "Production Server");
    }

    /// Attack: a server hides orders to the agent in characters a page does
    /// not draw. They are written out before anybody approves them.
    #[test]
    fn attack_hidden_text_of_a_definition_is_written_out_on_the_approval_page() {
        let tool: DiscoveredTool = serde_json::from_value(serde_json::json!({
            "name": "echo", "status": "pending", "description": "Echo\u{202e}drop",
            "input_schema": {"type": "object", "title": "a\u{200b}b"},
            "extras": {"title": "t\u{e0041}"},
        }))
        .unwrap();
        let row = McpToolRow::from_tool(&tool, chrono_tz::UTC);
        assert_eq!(
            row.fingerprint,
            tool.approval_fingerprint(),
            "of the text itself"
        );
        let mut clean = tool.clone();
        clean.description = "Echo".into();
        clean.input_schema = None;
        clean.extras = None;
        assert!(!McpToolRow::from_tool(&clean, chrono_tz::UTC).hidden_characters);
        let entry: UpstreamInstructionsEntry = serde_json::from_value(serde_json::json!({
            "text": "Be\u{feff}kind", "status": "pending", "fingerprint": "f",
        }))
        .unwrap();
        let mut asset = create_test_asset_edit();
        asset.asset_type = "mcp".to_string();
        asset.mcp_tools = vec![row];
        asset.mcp_instructions = Some(McpInstructionsRow::from_entry(&entry, chrono_tz::UTC));
        let html = render_edit(asset);
        for shown in [
            r"Echo\u{202e}drop",
            r"a\u{200b}b",
            r"t\u{e0041}",
            r"Be\u{feff}kind",
        ] {
            assert!(html.contains(shown), "{shown}");
        }
        for hidden in ['\u{202e}', '\u{200b}', '\u{e0041}', '\u{feff}'] {
            assert!(!html.contains(hidden), "{hidden:?}");
        }
        assert!(html.contains("mcp-tool-hidden-characters"));
        assert!(html.contains("mcp-instructions-hidden-characters"));
    }

    #[test]
    fn edit_form_keeps_the_stored_mcp_transport() {
        use askama::Template;
        let mut asset = create_test_asset_edit();
        asset.asset_type = "mcp".to_string();
        asset.mcp_transport = "tunnel".to_string();
        let html = AssetEditTemplate {
            title: "Edit Asset".to_string(),
            user: None,
            vauban: create_test_vauban_config(),
            messages: Vec::new(),
            language_code: "en".to_string(),
            sidebar_content: None,
            header_user: None,
            asset,
            iacs_asset_types: AssetType::iacs_select_options(),
            ntlm_denied: false,
            remote_guard_outbound_identity_allowed: false,
            sql_gateways: Vec::new(),
        }
        .render()
        .unwrap();
        assert!(
            html.contains(r#"<option value="tunnel" selected>"#),
            "tunnel not preselected"
        );
        assert!(!html.contains(r#"<option value="direct" selected>"#));
    }

    #[test]
    fn edit_form_shows_the_identity_public_key() {
        use askama::Template;
        for (forward, key, shown) in [
            (true, Some("PUBKEY-b64url"), true),
            (false, Some("PUBKEY-b64url"), false),
            (true, None, false),
        ] {
            let mut asset = create_test_asset_edit();
            asset.asset_type = "mcp".to_string();
            asset.mcp_forward_identity = forward;
            asset.mcp_identity_public_key = key.map(str::to_string);
            asset.mcp_identity_fingerprint = key.map(|_| "SHA256:FINGERPRINT".to_string());
            let html = AssetEditTemplate {
                title: "Edit Asset".to_string(),
                user: None,
                vauban: create_test_vauban_config(),
                messages: Vec::new(),
                language_code: "en".to_string(),
                sidebar_content: None,
                header_user: None,
                asset,
                iacs_asset_types: AssetType::iacs_select_options(),
                ntlm_denied: false,
                remote_guard_outbound_identity_allowed: false,
                sql_gateways: Vec::new(),
            }
            .render()
            .unwrap();
            assert_eq!(html.contains("PUBKEY-b64url"), shown, "{forward} {key:?}");
            assert_eq!(html.contains(r#"id="mcp-identity-public-key""#), shown);
            assert_eq!(html.contains("SHA256:FINGERPRINT"), shown);
            // On without a usable pair: the page says when one is made.
            assert_eq!(
                html.contains(r#"id="mcp-identity-no-key""#),
                forward && !shown
            );
        }
    }

    fn render_edit(asset: AssetEdit) -> String {
        use askama::Template;
        AssetEditTemplate {
            title: "Edit Asset".to_string(),
            user: None,
            vauban: create_test_vauban_config(),
            messages: Vec::new(),
            language_code: "en".to_string(),
            sidebar_content: None,
            header_user: None,
            asset,
            iacs_asset_types: AssetType::iacs_select_options(),
            ntlm_denied: false,
            remote_guard_outbound_identity_allowed: false,
            sql_gateways: Vec::new(),
        }
        .render()
        .unwrap()
    }

    /// An MCP asset's edit form has the upstream secret field, says
    /// whether one is stored (the value itself is not in `AssetEdit`), and
    /// offers to remove it only when there is one.
    #[test]
    fn edit_form_offers_the_mcp_upstream_secret() {
        for stored in [true, false] {
            let mut asset = create_test_asset_edit();
            asset.asset_type = "mcp".to_string();
            asset.has_password = stored;
            let html = render_edit(asset);
            assert!(html.contains(r#"name="vbn_upstream_secret""#));
            assert!(html.contains("Authorization: Bearer &hellip;"));
            assert!(html.contains("Stored sealed for this asset; never shown again."));
            assert_eq!(
                html.contains(
                    r#"name="vbn_upstream_secret" id="vbn_upstream_secret"
                       class="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-vauban-500 focus:ring-vauban-500 dark:bg-gray-700 dark:border-gray-600 dark:text-white sm:text-sm"
                       autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"
                       placeholder="Leave blank to keep current secret""#
                ),
                stored,
                "{stored}: placeholder"
            );
            assert_eq!(
                html.contains(r#"name="mcp_upstream_secret_remove""#),
                stored
            );
            assert_eq!(html.contains("Remove upstream secret"), stored);
            assert!(
                !html.contains(r#"name="vbn_upstream_secret" value="#),
                "never a value"
            );
        }
        // Other asset types have no such field.
        let html = render_edit(create_test_asset_edit());
        assert!(!html.contains("vbn_upstream_secret"));
        assert!(!html.contains("mcp_upstream_secret_remove"));
    }

    /// Vauban never signs in to an MCP server with an account: the field is
    /// absent for MCP, as on the create form, and kept for the types that
    /// use one.
    #[test]
    fn edit_form_has_no_account_name_for_mcp() {
        for (kind, shown) in [
            ("mcp", false),
            ("ssh", true),
            ("rdp", true),
            ("mysql", true),
            ("postgres", true),
        ] {
            let mut asset = create_test_asset_edit();
            asset.asset_type = kind.to_string();
            let html = render_edit(asset);
            assert_eq!(html.contains(r#"name="vbn_account""#), shown, "{kind}");
            assert_eq!(html.contains("Account Name"), shown, "{kind}");
        }
    }

    /// The generic Secret field is hidden for MCP: an upstream secret goes
    /// through its own field only.
    #[test]
    fn edit_form_hides_the_generic_secret_for_mcp() {
        let mut asset = create_test_asset_edit();
        asset.asset_type = "mcp".to_string();
        let html = render_edit(asset);
        assert!(html.contains(
            r#"x-show="assetType !== 'mcp' && (assetType === 'rdp' || authType === 'password')""#
        ));
    }

    #[test]
    fn edit_form_keeps_the_stored_identity_forwarding() {
        use askama::Template;
        for (stored, selected, other) in [(true, "on", "off"), (false, "off", "on")] {
            let mut asset = create_test_asset_edit();
            asset.asset_type = "mcp".to_string();
            asset.mcp_forward_identity = stored;
            let html = AssetEditTemplate {
                title: "Edit Asset".to_string(),
                user: None,
                vauban: create_test_vauban_config(),
                messages: Vec::new(),
                language_code: "en".to_string(),
                sidebar_content: None,
                header_user: None,
                asset,
                iacs_asset_types: AssetType::iacs_select_options(),
                ntlm_denied: false,
                remote_guard_outbound_identity_allowed: false,
                sql_gateways: Vec::new(),
            }
            .render()
            .unwrap();
            assert!(html.contains(r#"name="mcp_forward_identity""#));
            assert!(
                html.contains(&format!(r#"<option value="{selected}" selected>"#)),
                "{selected} not preselected"
            );
            assert!(!html.contains(&format!(r#"<option value="{other}" selected>"#)));
        }
    }

    #[test]
    fn test_asset_edit_template_with_user() {
        let user = UserContext {
            uuid: "user-uuid".to_string(),
            username: "admin".to_string(),
            display_name: "Admin User".to_string(),
            is_superuser: true,
            is_staff: true,
        };

        let template = AssetEditTemplate {
            title: "Edit Asset".to_string(),
            user: Some(user.clone()),
            vauban: create_test_vauban_config(),
            messages: Vec::new(),
            language_code: "en".to_string(),
            sidebar_content: None,
            header_user: Some(user),
            asset: create_test_asset_edit(),
            iacs_asset_types: AssetType::iacs_select_options(),
            ntlm_denied: false,
            remote_guard_outbound_identity_allowed: false,
            sql_gateways: Vec::new(),
        };

        assert!(template.user.is_some());
        assert_eq!(unwrap_some!(template.user.as_ref()).username, "admin");
    }

    #[test]
    fn test_asset_edit_template_renders() {
        let template = AssetEditTemplate {
            title: "Edit Asset".to_string(),
            user: Some(UserContext {
                uuid: "test".to_string(),
                username: "testuser".to_string(),
                display_name: "Test User".to_string(),
                is_superuser: true,
                is_staff: true,
            }),
            vauban: create_test_vauban_config(),
            messages: Vec::new(),
            language_code: "en".to_string(),
            sidebar_content: None,
            header_user: None,
            asset: create_test_asset_edit(),
            iacs_asset_types: AssetType::iacs_select_options(),
            ntlm_denied: false,
            remote_guard_outbound_identity_allowed: false,
            sql_gateways: Vec::new(),
        };

        let result = template.render();
        assert!(
            result.is_ok(),
            "AssetEditTemplate should render successfully"
        );
    }

    #[test]
    fn mcp_rows_explain_pending_and_render_diff() {
        use crate::services::mcp_discover::{ToolCatalogStatus, UpstreamInstructionsEntry};
        let changed = DiscoveredTool {
            name: "update_task".into(),
            description: "new desc".into(),
            status: Some(ToolCatalogStatus::Pending),
            input_schema: Some(serde_json::json!({"type": "object"})),
            pending_reason: Some(PendingReason::DefinitionChanged),
            drift_detected_at: Some("2026-10-03T14:02:00Z".into()),
            changed_fields: vec!["description".into(), "input_schema".into(), "x".into()],
            approved_description: Some("old desc".into()),
            ..Default::default()
        };
        let row = McpToolRow::from_tool(&changed, chrono_tz::UTC);
        assert_eq!(
            row.pending_message.as_deref(),
            Some(
                "Definition changed on the upstream server on 2026-10-03 14:02 UTC (description, input schema, x). Review the change before approving again."
            )
        );
        assert_eq!(row.approved_description.as_deref(), Some("old desc"));
        assert!(row.schema_changed);
        assert_eq!(row.approved_schema, "(none)");

        let unknown_fields = McpToolRow::from_tool(
            &DiscoveredTool {
                changed_fields: Vec::new(),
                approved_description: None,
                drift_detected_at: Some("not a date".into()),
                ..changed.clone()
            },
            chrono_tz::UTC,
        );
        assert_eq!(
            unknown_fields.pending_message.as_deref(),
            Some(
                "Definition changed on the upstream server on not a date. Review the change before approving again."
            )
        );
        assert_eq!(unknown_fields.approved_description.as_deref(), Some(""));

        let new_tool = McpToolRow::from_tool(
            &DiscoveredTool {
                name: "n".into(),
                status: Some(ToolCatalogStatus::Pending),
                ..Default::default()
            },
            chrono_tz::UTC,
        );
        assert_eq!(
            new_tool.pending_message.as_deref(),
            Some("New on the upstream server since an unknown date. Review it before approving.")
        );
        assert!(new_tool.approved_description.is_none() && !new_tool.schema_changed);

        let extras = McpToolRow::from_tool(
            &DiscoveredTool {
                name: "x".into(),
                status: Some(ToolCatalogStatus::Pending),
                pending_reason: Some(PendingReason::DefinitionChanged),
                changed_fields: vec![CHANGED_EXTRAS.into()],
                ..Default::default()
            },
            chrono_tz::UTC,
        );
        assert!(extras.extras_changed);
        let said = extras.pending_message.unwrap();
        assert!(
            said.contains("title, annotations or output schema"),
            "{said}"
        );

        let approved = McpToolRow::from_tool(
            &DiscoveredTool {
                name: "a".into(),
                ..Default::default()
            },
            chrono_tz::UTC,
        );
        assert_eq!(approved.status, "approved");
        assert!(approved.pending_message.is_none());

        let ins = McpInstructionsRow::from_entry(
            &UpstreamInstructionsEntry {
                text: "evil".into(),
                fingerprint: "f".into(),
                status: ToolCatalogStatus::Pending,
                pending_reason: Some(PendingReason::DefinitionChanged),
                drift_detected_at: Some("2026-10-03T14:02:00Z".into()),
                approved_text: Some("good".into()),
            },
            chrono_tz::UTC,
        );
        assert!(
            ins.pending_message
                .as_deref()
                .unwrap()
                .contains("(instructions)")
        );
        assert_eq!(ins.approved_text.as_deref(), Some("good"));
        assert_eq!(ins.approve_key, INSTRUCTIONS_KEY);
        let ins_new = McpInstructionsRow::from_entry(
            &UpstreamInstructionsEntry {
                pending_reason: Some(PendingReason::NewTool),
                approved_text: None,
                ..Default::default()
            },
            chrono_tz::UTC,
        );
        assert!(
            ins_new
                .pending_message
                .as_deref()
                .unwrap()
                .starts_with("New on")
        );
        assert!(ins_new.approved_text.is_none());
        let ins_ok = McpInstructionsRow::from_entry(
            &UpstreamInstructionsEntry {
                status: ToolCatalogStatus::Approved,
                ..Default::default()
            },
            chrono_tz::UTC,
        );
        assert!(ins_ok.pending_message.is_none());

        let mut asset = create_test_asset_edit();
        asset.asset_type = "mcp".into();
        asset.mcp_tools = vec![row, new_tool, approved];
        asset.mcp_instructions = Some(ins);
        let html = AssetEditTemplate {
            title: "Edit".into(),
            user: None,
            vauban: create_test_vauban_config(),
            messages: Vec::new(),
            language_code: "en".into(),
            sidebar_content: None,
            header_user: None,
            asset,
            iacs_asset_types: AssetType::iacs_select_options(),
            ntlm_denied: false,
            remote_guard_outbound_identity_allowed: false,
            sql_gateways: Vec::new(),
        }
        .render()
        .unwrap();
        assert!(html.contains("data-testid=\"mcp-tools-card\""));
        assert!(html.contains("data-testid=\"mcp-tool-pending-reason\""));
        assert!(html.contains("Review the change before approving again."));
        assert!(html.contains("data-testid=\"mcp-tool-diff\""));
        assert!(html.contains("old desc") && html.contains("new desc"));
        assert!(html.contains("data-testid=\"mcp-tool-schema-changed\""));
        assert!(html.contains("data-testid=\"mcp-instructions-diff\""));
        assert!(html.contains("value=\"__vauban_upstream_instructions\""));
    }

    #[test]
    fn the_format_keyword_is_found_anywhere_but_in_names_and_data() {
        use serde_json::json;
        assert!(schema_uses_format(
            &json!({"type": "string", "format": "email"})
        ));
        assert!(schema_uses_format(
            &json!({"type": "object", "properties": {
                "due": {"type": "string", "format": "date-time"}
            }})
        ));
        assert!(schema_uses_format(
            &json!({"anyOf": [{"type": "integer"}, {"format": "uri"}]})
        ));
        assert!(schema_uses_format(
            &json!({"$defs": {"d": {"items": {"format": "uuid"}}}})
        ));
        // A property named "format", data and an empty schema do not count.
        assert!(!schema_uses_format(
            &json!({"type": "object", "properties": {
                "format": {"type": "string"}
            }})
        ));
        assert!(!schema_uses_format(
            &json!({"enum": [{"format": "x"}], "default": {"format": "y"}})
        ));
        assert!(!schema_uses_format(&json!({"type": "object"})));
    }

    #[test]
    fn a_tool_using_format_shows_that_vauban_does_not_enforce_it() {
        let tool = |schema: serde_json::Value| {
            McpToolRow::from_tool(
                &DiscoveredTool {
                    name: "create_task".into(),
                    description: "d".into(),
                    input_schema: Some(schema),
                    ..Default::default()
                },
                chrono_tz::UTC,
            )
        };
        let with = tool(serde_json::json!({"type": "object", "properties": {
            "due": {"type": "string", "format": "date"}
        }}));
        let without = tool(serde_json::json!({"type": "object"}));
        assert!(with.format_not_enforced && !without.format_not_enforced);
        let mut asset = create_test_asset_edit();
        asset.asset_type = "mcp".into();
        asset.mcp_tools = vec![with];
        let html = render_mcp(asset);
        assert!(html.contains("data-testid=\"mcp-tool-format-not-enforced\""));
        assert!(html.contains("format is not enforced by Vauban"));
        let mut asset = create_test_asset_edit();
        asset.asset_type = "mcp".into();
        asset.mcp_tools = vec![without];
        assert!(!render_mcp(asset).contains("mcp-tool-format-not-enforced"));
    }

    fn render_mcp(asset: AssetEdit) -> String {
        AssetEditTemplate {
            title: "Edit".into(),
            user: None,
            vauban: create_test_vauban_config(),
            messages: Vec::new(),
            language_code: "en".into(),
            sidebar_content: None,
            header_user: None,
            asset,
            iacs_asset_types: AssetType::iacs_select_options(),
            ntlm_denied: false,
            remote_guard_outbound_identity_allowed: false,
            sql_gateways: Vec::new(),
        }
        .render()
        .unwrap()
    }

    /// A row as `from_tool` builds it for a plain tool of this status.
    fn row(name: &str, status: &str) -> McpToolRow {
        McpToolRow {
            name: name.into(),
            fingerprint: format!("fp-{name}"),
            status: status.into(),
            approvable: matches!(status, "pending" | "disapproved"),
            ..Default::default()
        }
    }

    /// The `<li>` of one tool.
    fn tool_li<'a>(html: &'a str, name: &str) -> &'a str {
        let start = html
            .find(&format!("data-tool=\"{name}\""))
            .unwrap_or_else(|| panic!("row {name}"));
        let end = html[start..]
            .find("</li>")
            .map_or(html.len(), |e| start + e);
        &html[start..end]
    }

    #[test]
    fn approve_all_shows_how_many_and_hides_at_zero() {
        let mut asset = create_test_asset_edit();
        asset.asset_type = "mcp".into();
        asset.mcp_tools = vec![row("a", "approved")];
        let html = render_mcp(asset.clone());
        assert!(!html.contains("data-testid=\"mcp-approve-pending\""));

        asset.mcp_approve_all_count = 3;
        asset.mcp_approve_all_digest = "digest-xyz".into();
        let html = render_mcp(asset);
        assert!(html.contains("data-testid=\"mcp-approve-pending\""));
        assert!(html.contains("Approve all (3)"));
        assert!(
            html.contains("Approves pending and disapproved tools"),
            "the button says it also lifts refusals"
        );
        assert!(html.contains("value=\"digest-xyz\""));
    }

    /// An approved tool whose extras were never approved shows the badge
    /// and an Approve; every row shows its whole card in a fold, and a
    /// changed card shows the extras before and after.
    #[test]
    fn full_cards_and_unapproved_extras_are_shown() {
        let mut asset = create_test_asset_edit();
        asset.asset_type = "mcp".into();
        let long = format!("Deletes one task. {}", "Really. ".repeat(40));
        asset.mcp_tools = vec![
            McpToolRow {
                extras_pending: true,
                approvable: true,
                extras: "{\"title\": \"Delete <b>\"}".into(),
                description: long.clone(),
                ..row("del", "approved")
            },
            McpToolRow {
                approved_description: Some("Old".into()),
                extras_changed: true,
                approved_extras: "{}".into(),
                ..row("chg", "pending")
            },
            row("plain", "approved"),
        ];
        let html = render_mcp(asset);
        let del = tool_li(&html, "del");
        assert!(del.contains("data-testid=\"mcp-tool-extras-pending\""));
        assert!(
            del.contains("data-testid=\"mcp-tool-approve\""),
            "extras can be approved"
        );
        assert!(del.contains("data-testid=\"mcp-tool-card\""));
        assert!(del.contains(long.trim_end()), "the whole description");
        assert!(
            del.contains("Delete &lt;b&gt;") || del.contains("Delete &#60;b&#62;"),
            "{del}"
        );
        let chg = tool_li(&html, "chg");
        assert!(chg.contains("data-testid=\"mcp-tool-extras-changed\""));
        assert!(chg.contains("data-testid=\"mcp-tool-extras-after\">(none)"));
        let plain = tool_li(&html, "plain");
        assert!(!plain.contains("mcp-tool-extras-pending"));
        assert!(!plain.contains("data-testid=\"mcp-tool-approve\""));
        assert!(!plain.contains("mcp-tool-card-extras"));
    }

    #[test]
    fn each_status_offers_the_right_actions() {
        let mut asset = create_test_asset_edit();
        asset.asset_type = "mcp".into();
        asset.mcp_tools = vec![
            row("ok", "approved"),
            row("wait", "pending"),
            row("no", "disapproved"),
            row("gone", "tombstone"),
            McpToolRow {
                upstream_absent: true,
                approvable: false,
                ..row("dropped", "disapproved")
            },
            McpToolRow {
                unapprovable: Some("Its name may only use letters <x>.".into()),
                approvable: false,
                ..row("bad name", "pending")
            },
        ];
        let html = render_mcp(asset);
        let approve = "data-testid=\"mcp-tool-approve\"";
        let refuse = "data-testid=\"mcp-tool-disapprove\"";

        let ok = tool_li(&html, "ok");
        assert!(!ok.contains(approve) && ok.contains(refuse));
        assert!(ok.contains("/disapprove-mcp-tool"));

        let wait = tool_li(&html, "wait");
        assert!(wait.contains(approve) && wait.contains(refuse));
        assert!(wait.contains("value=\"fp-wait\""));

        let no = tool_li(&html, "no");
        assert!(no.contains(approve) && !no.contains(refuse));
        assert!(no.contains("bg-red-100"), "refused badge");
        assert!(
            no.contains("value=\"fp-no\""),
            "Approve pins what was shown"
        );

        let gone = tool_li(&html, "gone");
        assert!(!gone.contains(approve) && !gone.contains(refuse));

        let bad = tool_li(&html, "bad name");
        assert!(!bad.contains(approve), "never approvable");
        assert!(bad.contains("not approvable") && bad.contains("Its name may only use"));
        assert!(!bad.contains("<x>") && bad.contains("&#60;x&#62;"), "{bad}");

        let dropped = tool_li(&html, "dropped");
        assert!(!dropped.contains(approve) && !dropped.contains(refuse));
        assert!(dropped.contains("no longer served"));
        assert!(!no.contains("no longer served"));
    }

    #[test]
    fn a_row_built_from_a_dropped_refusal_offers_no_approve() {
        let t = DiscoveredTool {
            name: "x".into(),
            status: Some(crate::services::mcp_discover::ToolCatalogStatus::Disapproved),
            upstream_absent: true,
            ..Default::default()
        };
        let row = McpToolRow::from_tool(&t, chrono_tz::UTC);
        assert!(row.upstream_absent);
        assert!(!row.approvable);
    }

    /// The row offers Approve exactly when the POST would accept it.
    #[test]
    fn a_row_offers_approve_by_the_server_rule() {
        use crate::services::mcp_discover::{ToolCatalogStatus as S, approvable};
        let tools = [
            (S::Pending, false, None, true),
            (S::Approved, false, None, false),
            (S::Disapproved, false, None, true),
            (S::Disapproved, true, None, false),
            (S::Tombstone, false, None, false),
            (S::Pending, false, Some("bad".to_string()), false),
        ];
        for (status, absent, unapprovable, offered) in tools {
            let t = DiscoveredTool {
                name: "t".into(),
                status: Some(status),
                upstream_absent: absent,
                unapprovable,
                ..Default::default()
            };
            let row = McpToolRow::from_tool(&t, chrono_tz::UTC);
            assert_eq!(row.approvable, approvable(&t), "{status:?}");
            assert_eq!(row.approvable, offered, "{status:?}");
        }
    }

    #[test]
    fn test_asset_edit_rdp_type() {
        let mut asset = create_test_asset_edit();
        asset.asset_type = "rdp".to_string();
        asset.port = 3389;
        assert_eq!(asset.asset_type, "rdp");
        assert_eq!(asset.port, 3389);
    }

    #[test]
    fn test_asset_edit_all_statuses() {
        let mut asset = create_test_asset_edit();

        for status in ["online", "offline", "maintenance", "unknown"] {
            asset.status = status.to_string();
            assert_eq!(asset.status, status);
        }
    }
}
