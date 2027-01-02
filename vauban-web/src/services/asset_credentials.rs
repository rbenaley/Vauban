//! Credentials of an asset, from the web forms and from the API.
//!
//! One implementation for both: what may be stored on which type of
//! asset, how a key pair is generated or checked, what an edit keeps,
//! and how secrets are sealed. Secrets only go in: nothing here returns
//! one, and no error of this module quotes a value.
//!
//! # Sealing
//!
//! [`seal`] is the only way to a row. A secret that was not already on
//! the row is encrypted by the vault; without a vault, or if it fails,
//! nothing is written. A value that already looks like a vault envelope
//! is refused unless it is the one the row holds: stored as it came, it
//! would never have been encrypted, and the proxies would hand it to the
//! vault as if it had.

use serde::Deserialize;
use serde_json::Value;
use shared::vault_envelope::is_vault_envelope;

use crate::error::{AppError, AppResult};
use crate::ipc::VaultCryptoClient;
use crate::models::asset::{AssetType, CREDENTIAL_FIELDS, TrustAnchorFlag};
use shared::asset_secret::{
    DOMAIN_GATEWAY, DOMAIN_MCP, DOMAIN_RDP, DOMAIN_SQL, DOMAIN_SSH, FORMAT, FORMAT_KEY, SSH_FIELDS,
    SecretUse,
};

/// Shown when a secret cannot be encrypted. Nothing was written.
pub const VAULT_UNAVAILABLE_MESSAGE: &str =
    "The vault is not available: credentials cannot be stored. Nothing was saved.";

/// Shown when a secret arrives in the form the vault gives to
/// ciphertext.
pub const ENVELOPE_REFUSED_MESSAGE: &str = "A credential must be sent in clear: this value has the form of a stored, encrypted one (vN:...)";

/// Shown to a provisioning key that sends an asset elsewhere while its
/// stored credentials would follow.
pub const RESUBMIT_MESSAGE: &str = "This change redirects the asset, and its stored credentials would follow. Send every credential again in the same request, or clear them (credentials.clear).";

/// Shown when the SSH key pair could not be generated.
pub const KEYGEN_FAILED_MESSAGE: &str = "Failed to generate SSH key pair";

/// The `credentials` block of an API request. Write-only: an answer
/// names the credentials that are set, never their value.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialsRequest {
    /// Account on the target (SSH, RDP). A SQL asset has `db_role`.
    #[serde(default)]
    pub username: Option<String>,
    /// SSH: `password` or `ssh_key`. Deduced from the fields sent when
    /// absent.
    #[serde(default)]
    pub auth_type: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// SSH key: `generated` (a new Ed25519 pair, each time it is sent)
    /// or `existing` (the pair below).
    #[serde(default)]
    pub key_source: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    /// Erase every stored credential. Sent alone.
    #[serde(default)]
    pub clear: bool,
}

/// The names of the fields that were sent, never a value.
impl std::fmt::Debug for CredentialsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sent: Vec<&str> = self.sent().collect();
        write!(f, "CredentialsRequest(<fields: {}>)", sent.join(", "))
    }
}

impl CredentialsRequest {
    fn fields(&self) -> [(&'static str, Option<&str>); 7] {
        [
            ("username", self.username.as_deref()),
            ("auth_type", self.auth_type.as_deref()),
            ("password", self.password.as_deref()),
            ("key_source", self.key_source.as_deref()),
            ("private_key", self.private_key.as_deref()),
            ("public_key", self.public_key.as_deref()),
            ("passphrase", self.passphrase.as_deref()),
        ]
    }

    fn sent(&self) -> impl Iterator<Item = &'static str> {
        self.fields()
            .into_iter()
            .filter(|(_, value)| value.is_some())
            .map(|(name, _)| name)
            .chain(self.clear.then_some("clear"))
    }

    /// The fields that mean something on this type of asset.
    const fn accepted(asset_type: AssetType) -> &'static [&'static str] {
        match asset_type {
            AssetType::Ssh => &[
                "username",
                "auth_type",
                "password",
                "key_source",
                "private_key",
                "public_key",
                "passphrase",
                "clear",
            ],
            AssetType::Rdp => &["username", "password", "clear"],
            AssetType::Mysql | AssetType::Postgres => &["password", "clear"],
            // The operator signs in with the key of its workstation, or
            // the agent brings its own: the asset holds no secret. One
            // that is there from elsewhere can still be erased.
            AssetType::Mcp
            | AssetType::IacsModbus
            | AssetType::IacsOpcua
            | AssetType::IacsProfinet
            | AssetType::IacsIec104
            | AssetType::IacsEnip
            | AssetType::IacsBacnetSc
            | AssetType::IacsDnp3
            | AssetType::IacsIec61850
            | AssetType::IacsTcp => &["clear"],
        }
    }

    /// The document of an asset once this block is applied to it, with
    /// the new secrets in clear: [`seal`] must follow. The error is a
    /// sentence for the client; it names fields, never values.
    pub fn apply(
        &self,
        asset_type: AssetType,
        hostname: &str,
        stored: &Value,
    ) -> Result<Value, String> {
        let accepted = Self::accepted(asset_type);
        if let Some(name) = self.sent().find(|name| !accepted.contains(name)) {
            return Err(format!(
                "credentials.{name} is not accepted on this type of asset"
            ));
        }
        if let Some((name, _)) = self
            .fields()
            .into_iter()
            .find(|(_, value)| value.is_some_and(|v| v.trim().is_empty()))
        {
            return Err(format!(
                "credentials.{name} is empty: leave it out to keep the stored value"
            ));
        }
        if self.clear {
            return if self.sent().count() == 1 {
                Ok(without_credentials(stored))
            } else {
                Err("credentials.clear is sent alone".to_string())
            };
        }
        refuse_envelopes([&self.password, &self.private_key, &self.passphrase])?;
        // The width of the column; and a line break would end up in the
        // comment of a generated key.
        if self
            .username
            .as_deref()
            .is_some_and(|u| u.chars().count() > 100 || u.chars().any(char::is_control))
        {
            return Err(
                "credentials.username must be at most 100 characters without control characters"
                    .to_string(),
            );
        }
        if asset_type != AssetType::Ssh {
            let next = compute_updated_connection_config(
                stored,
                asset_type,
                self.username.as_deref(),
                None,
                self.password.as_deref(),
                None,
                None,
                None,
                None,
                None,
                None,
            );
            return Ok(next);
        }
        self.apply_ssh(hostname, stored)
    }

    fn apply_ssh(&self, hostname: &str, stored: &Value) -> Result<Value, String> {
        let text = |key: &str| stored.get(key).and_then(Value::as_str);
        let sends_key = self.key_source.is_some()
            || self.private_key.is_some()
            || self.public_key.is_some()
            || self.passphrase.is_some();
        let auth_type = match self.auth_type.as_deref() {
            Some(sent) => Some(sent),
            None if sends_key => Some("ssh_key"),
            None if self.password.is_some() => Some("password"),
            None => text("auth_type"),
        };
        match auth_type {
            Some("password") if sends_key => {
                return Err("key fields are not accepted with auth_type password".to_string());
            }
            Some("ssh_key") if self.password.is_some() => {
                return Err(
                    "credentials.password is not accepted with auth_type ssh_key".to_string(),
                );
            }
            None | Some("password" | "ssh_key") => {}
            Some(_) => return Err("credentials.auth_type must be password or ssh_key".to_string()),
        }
        let username = self.username.as_deref().or_else(|| text("username"));
        let pair = match self.key_source.as_deref() {
            Some("generated") => {
                if self.private_key.is_some()
                    || self.public_key.is_some()
                    || self.passphrase.is_some()
                {
                    return Err("no key is sent with key_source generated".to_string());
                }
                Some(KeyPair::generate(username, hostname)?)
            }
            None if !sends_key => None,
            None | Some("existing") => Some(KeyPair::import(
                self.public_key.as_deref().unwrap_or(""),
                self.private_key.as_deref().unwrap_or(""),
                self.passphrase.as_deref(),
            )?),
            Some(_) => {
                return Err("credentials.key_source must be generated or existing".to_string());
            }
        };
        let source = pair
            .as_ref()
            .map(|_| self.key_source.as_deref().unwrap_or("existing"));
        let next = compute_updated_connection_config(
            stored,
            AssetType::Ssh,
            self.username.as_deref(),
            auth_type,
            self.password.as_deref(),
            pair.as_ref().map(|p| p.private_key.as_str()),
            self.passphrase.as_deref(),
            None,
            source,
            pair.as_ref().map(|p| p.public_key.as_str()),
            None,
        );
        // A mode without its secret would be an asset no one can open.
        if auth_type.is_some() {
            let set = |key: &str| next.get(key).and_then(Value::as_str);
            validate_required_credentials(
                AssetType::Ssh,
                auth_type,
                set("password"),
                set("private_key"),
                Some("existing"),
                set("ssh_public_key"),
            )?;
        }
        Ok(next)
    }
}

/// An SSH key pair on its way to a row. Neither `Debug` nor `Clone`:
/// the private half is in clear.
pub struct KeyPair {
    pub private_key: String,
    pub public_key: String,
}

impl KeyPair {
    /// A new Ed25519 pair, commented `<account>@<host>`.
    pub fn generate(username: Option<&str>, hostname: &str) -> Result<Self, String> {
        let account = username
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("vauban");
        let comment = format!("{account}@{}", hostname.trim());
        match shared::ssh_keygen::generate_ed25519_keypair(&comment) {
            Ok(pair) => Ok(Self {
                private_key: pair.private_openssh.to_string(),
                public_key: pair.public_openssh.clone(),
            }),
            Err(e) => {
                tracing::error!("SSH keygen failed: {}", e);
                Err(KEYGEN_FAILED_MESSAGE.to_string())
            }
        }
    }

    /// A pair brought by the operator: the two halves must match, and
    /// the private one must open with the passphrase.
    pub fn import(
        public_key: &str,
        private_key: &str,
        passphrase: Option<&str>,
    ) -> Result<Self, String> {
        // Stored in clear and shown: it is one line, and no more. What
        // follows the key is a comment, where the private half would go
        // unnoticed if both files were pasted here.
        if public_key.trim().chars().any(char::is_control) || public_key.contains("PRIVATE KEY") {
            return Err(
                "The public key must be a single line, and only the public key".to_string(),
            );
        }
        match shared::ssh_keygen::verify_public_private_pair(public_key, private_key, passphrase) {
            Ok((public_key, _fingerprint)) => Ok(Self {
                private_key: private_key.to_string(),
                public_key,
            }),
            Err(e) => {
                tracing::warn!("Imported SSH key pair rejected: {}", e);
                Err(e.to_string())
            }
        }
    }
}

/// Refuse a secret that already looks like ciphertext of the vault.
pub fn refuse_envelopes<'a, S>(
    secrets: impl IntoIterator<Item = &'a Option<S>>,
) -> Result<(), String>
where
    S: AsRef<str> + 'a,
{
    if secrets
        .into_iter()
        .flatten()
        .any(|secret| is_vault_envelope(secret.as_ref().trim()))
    {
        return Err(ENVELOPE_REFUSED_MESSAGE.to_string());
    }
    Ok(())
}

/// The credential fields somebody gave for a server. The seed an MCP asset
/// signs its visits with is not one: Vauban made it, no server ever gets
/// it, and the upstreams know its public half.
fn given_fields() -> impl Iterator<Item = &'static str> {
    CREDENTIAL_FIELDS
        .into_iter()
        .filter(|field| *field != crate::services::mcp_identity_key::SIGNING_KEY_FIELD)
}

/// `config` without its credentials and without what described them. The
/// identity key of an MCP asset stays ([`given_fields`]).
fn without_credentials(config: &Value) -> Value {
    let mut next = config.as_object().cloned().unwrap_or_default();
    for key in given_fields().chain([
        "auth_type",
        "ssh_public_key",
        "ssh_key_source",
        "ssh_pubkey_pushed",
    ]) {
        next.remove(key);
    }
    Value::Object(next)
}

fn secret<'a>(config: &'a Value, field: &str) -> Option<&'a str> {
    config
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Whether `next` still holds a secret that was stored in `stored`.
///
/// This is what "sent again or cleared" means: not that a block was
/// sent, but that nothing stored is left. Decided on what is there, not
/// on the type of the asset.
pub fn keeps_a_stored_secret(stored: &Value, next: &Value) -> bool {
    given_fields()
        .any(|field| secret(stored, field).is_some_and(|old| secret(next, field) == Some(old)))
}

/// Encrypt the new secrets of `config` before it is written.
///
/// `stored` is the document the row holds (an empty one for a new
/// asset), and `asset` is what the secrets are sealed for: its type and
/// its UUID. Fails, and then nothing may be written, when there is a new
/// secret and no vault to encrypt it, or when a new value pretends to
/// be encrypted already. A document without a new secret needs no vault.
///
/// The copies of SSH secrets for the SQL proxy follow the secrets: see
/// [`encrypt_connection_config`]. A document is marked as following ADR 016
/// (`shared::asset_secret::FORMAT_KEY`) unless it keeps a ciphertext of before,
/// which no proxy opens and which only the offline migration can read.
///
/// An identity seed the row holds in clear is removed, not sealed
/// (`mcp_identity_key::forget_a_stored_clear_seed`).
pub async fn seal(
    vault: Option<&VaultCryptoClient>,
    config: &mut Value,
    stored: &Value,
    (asset_type, asset_uuid): (AssetType, &uuid::Uuid),
) -> AppResult<()> {
    if asset_type == AssetType::Mcp {
        crate::services::mcp_identity_key::forget_a_stored_clear_seed(config, stored);
    }
    follow_gateway_copies(config, stored, asset_type);
    let mut has_new = false;
    let mut keeps_an_old_one = false;
    for field in CREDENTIAL_FIELDS {
        let Some(value) = secret(config, field) else {
            continue;
        };
        if secret(stored, field) == Some(value) {
            keeps_an_old_one |= stored.get(FORMAT_KEY).is_none() && is_vault_envelope(value);
            continue;
        }
        if is_vault_envelope(value.trim()) {
            return Err(AppError::Validation(ENVELOPE_REFUSED_MESSAGE.to_string()));
        }
        has_new = true;
    }
    match vault {
        Some(vault) => encrypt_connection_config(vault, config, asset_type, asset_uuid).await?,
        None if has_new => return Err(AppError::Ipc(VAULT_UNAVAILABLE_MESSAGE.to_string())),
        None => return Ok(()),
    }
    if let Some(obj) = config.as_object_mut() {
        if keeps_an_old_one || !given_fields().any(|f| obj.contains_key(f)) {
            obj.remove(FORMAT_KEY);
        } else {
            obj.insert(FORMAT_KEY.to_string(), FORMAT.into());
        }
    }
    Ok(())
}

/// The copies of the SSH secrets for the SQL proxy, before anything is
/// encrypted: the copy of a secret that is kept is the one the row holds, and
/// there is none for a secret that is gone, that is new (it is encrypted with
/// it), or of another protocol. What the document says of them is not read.
fn follow_gateway_copies(config: &mut Value, stored: &Value, asset_type: AssetType) {
    for (field, copy, _) in SSH_FIELDS {
        let kept = asset_type == AssetType::Ssh
            && secret(config, field).is_some_and(|now| secret(stored, field) == Some(now));
        let copied = stored.get(copy).filter(|_| kept).cloned();
        let Some(obj) = config.as_object_mut() else {
            return;
        };
        match copied {
            Some(value) => obj.insert(copy.to_string(), value),
            None => obj.remove(copy),
        };
    }
}

/// What a web page says when [`seal`] fails.
pub fn seal_failure(error: &AppError) -> String {
    match error {
        AppError::Validation(message) => message.clone(),
        _ => {
            tracing::error!("Failed to encrypt connection config: {}", error);
            VAULT_UNAVAILABLE_MESSAGE.to_string()
        }
    }
}

/// Everything that decides where the credentials of an asset are sent
/// and what the other end is recognized by, except the SSH host key and
/// the RDP certificate, which have routes of their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub hostname: String,
    pub port: i32,
    /// Mode, gateway and TLS name of a SQL route.
    pub route: (Option<String>, Option<i32>, Option<String>),
    anchors: [Option<String>; 2],
    rdp: Option<crate::services::rdp_auth_mode::RdpAuthSettings>,
    mcp: Option<(String, String)>,
}

impl Destination {
    pub fn new(
        asset_type: AssetType,
        hostname: &str,
        port: i32,
        route: (Option<String>, Option<i32>, Option<String>),
        config: &Value,
    ) -> Self {
        use crate::services::rdp_auth_mode::{RdpAuthSettings, stored_domain, stored_mode};
        let text = |key: &str| {
            config
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        Self {
            hostname: hostname.to_string(),
            port,
            route,
            anchors: [
                text(shared::db_mandate::CONFIG_TLS_CA_PEM),
                text(shared::db_mandate::CONFIG_TLS_CERT_PIN),
            ],
            rdp: (asset_type == AssetType::Rdp).then(|| RdpAuthSettings {
                mode: stored_mode(config),
                domain: stored_domain(config),
            }),
            mcp: (asset_type == AssetType::Mcp).then(|| {
                (
                    text("transport").unwrap_or_else(|| "direct".to_string()),
                    text("mcp_upstream_tls_spki")
                        .or_else(|| text("tls_spki_pin"))
                        .unwrap_or_default(),
                )
            }),
        }
    }

    pub fn of(asset: &crate::models::asset::Asset) -> Self {
        Self::new(
            asset.asset_type,
            &asset.hostname,
            asset.port,
            (
                asset.db_route_mode.clone(),
                asset.ssh_gateway_asset_id,
                asset.db_tls_server_name.clone(),
            ),
            &asset.connection_config,
        )
    }

    /// What changes between the two in the route of a SQL asset and in what
    /// its server is recognized by, in words. A SQL certificate is checked
    /// against a name and an authority, which are settings of the asset: no
    /// pinned identity says the server is still the same one. Nor does one
    /// say it of an MCP server whose pin is typed with the rest.
    pub fn route_changes(&self, after: &Self) -> Vec<&'static str> {
        let (old_mode, old_gateway, old_name) = &self.route;
        let (mode, gateway, name) = &after.route;
        let mut changed = Vec::new();
        for (differs, what) in [
            (old_mode != mode, "route_mode"),
            (old_gateway != gateway, "gateway"),
            (old_name != name, "tls_server_name"),
            (self.anchors[0] != after.anchors[0], "tls_ca"),
            (self.anchors[1] != after.anchors[1], "tls_pin"),
            // The pin of an MCP server is a setting of the same form.
            (
                self.mcp.as_ref().map(|m| &m.1) != after.mcp.as_ref().map(|m| &m.1),
                "mcp_tls_pin",
            ),
            // Behind a gateway without TLS, the server itself shows nothing:
            // its address on the gateway is all that names it.
            (
                mode.as_deref() == Some("ssh_loopback") && !self.same_address(after),
                "address",
            ),
        ] {
            if differs {
                changed.push(what);
            }
        }
        changed
    }

    /// Whether the two are at one address.
    pub fn same_address(&self, other: &Self) -> bool {
        self.hostname == other.hostname && self.port == other.port
    }
}

/// A user changed who the server of a SQL or an MCP asset is, and did not say that the
/// stored credentials go with it.
pub const ROUTE_NOT_CONFIRMED: &str = "This asset keeps a stored secret, and its route or the identity of its server changes: the secret would be sent to the server these settings name. Confirm that (confirm_route_change), or send the secret again.";

/// The changes of route of an edit that keeps a stored secret of a SQL or an
/// MCP asset; empty when there is nothing to confirm. `Err`: a confirmation is
/// needed and was not given.
pub fn confirmed_route_changes(
    existing: &crate::models::asset::Asset,
    after: &Destination,
    config: &Value,
    confirmed: bool,
) -> Result<Vec<&'static str>, &'static str> {
    let named_by_settings = existing.asset_type.is_sql() || existing.asset_type == AssetType::Mcp;
    if !named_by_settings || !keeps_a_stored_secret(&existing.connection_config, config) {
        return Ok(Vec::new());
    }
    let changed = Destination::of(existing).route_changes(after);
    if changed.is_empty() || confirmed {
        Ok(changed)
    } else {
        Err(ROUTE_NOT_CONFIRMED)
    }
}

/// Drop the mark of a server refused when what the server is recognized by
/// changes: another one is accepted.
pub fn forget_refused_sql_server(before: &Destination, after: &Destination, config: &mut Value) {
    if !before.route_changes(after).is_empty()
        && let Some(obj) = config.as_object_mut()
    {
        obj.remove(TrustAnchorFlag::SqlServerCertMismatch.key());
    }
}

/// Remove the pinned SSH host key and RDP certificate, and what was
/// noted about them: they were the identity of another address.
///
/// For a provisioning key only. A user who moves an asset keeps its pins:
/// they are what stops its secret from reaching another server.
pub fn forget_pins(config: &mut Value) {
    if let Some(obj) = config.as_object_mut() {
        for flag in TrustAnchorFlag::PINNED_APART {
            obj.remove(flag.key());
            obj.remove(flag.pin_key());
            obj.remove(flag.fingerprint_key());
        }
    }
}

/// The MCP settings of an API request, checked as the web form does.
pub fn apply_mcp_settings(
    config: &mut Value,
    asset_type: AssetType,
    transport: Option<&str>,
    tls_spki: Option<&str>,
) -> Result<(), String> {
    if asset_type != AssetType::Mcp {
        return if transport.is_some() || tls_spki.is_some() {
            Err("mcp_transport and mcp_tls_spki are only valid on an MCP asset".to_string())
        } else {
            Ok(())
        };
    }
    if transport.is_some_and(|t| !matches!(t.trim(), "direct" | "tunnel")) {
        return Err("mcp_transport must be direct or tunnel".to_string());
    }
    apply_mcp_tls_spki(config, tls_spki)?;
    apply_mcp_transport(config, asset_type, transport);
    Ok(())
}

/// Reject combinations of `asset_type` + auth fields that are nonsensical
/// for the chosen protocol. Returns the user-facing error message that
/// should be surfaced via flash redirect.
///
/// Currently the only forbidden combination is RDP + private-key auth:
///
/// - RDP does not understand SSH key material; storing one would leave a
///   dormant secret on the row that the proxy would never use, and would
///   silently reactivate on the next operator looking at the form (see
///   the SEC-11 carryover scenario closed in this same change).
/// - SSH accepts both `password` and `private_key`, no further check
///   needed at this layer (length validation lives elsewhere).
///
/// We refuse rather than silently strip so an operator who pasted a key
/// learns immediately that the field will not be honoured, instead of
/// discovering the mistake during a later session establishment.
pub(crate) fn validate_auth_inputs(
    asset_type: crate::models::asset::AssetType,
    auth_type: Option<&str>,
    private_key: Option<&str>,
    passphrase: Option<&str>,
) -> Result<(), String> {
    use crate::models::asset::AssetType;

    if asset_type == AssetType::Rdp {
        if matches!(auth_type, Some("ssh_key")) {
            return Err("Key-based authentication is not supported for RDP assets. \
                 Use password authentication instead."
                .to_string());
        }
        if private_key.is_some_and(|s| !s.is_empty()) {
            return Err(
                "Private key field is not allowed for RDP assets. Clear it and \
                 retry with password authentication."
                    .to_string(),
            );
        }
        if passphrase.is_some_and(|s| !s.is_empty()) {
            return Err(
                "Passphrase field is not allowed for RDP assets. Clear it and \
                 retry with password authentication."
                    .to_string(),
            );
        }
    }

    // IACS assets carry NO per-asset credentials (auth lives on EWS
    // public keys). Reject any tampered submission that smuggles
    // `private_key`, `passphrase`, or a non-default `auth_type` so
    // the form cannot be used to seed credentials on an IACS row.
    if asset_type.is_iacs() {
        if auth_type.is_some_and(|s| !s.trim().is_empty()) {
            return Err("Authentication type must not be set on IACS assets. \
                 Authentication is handled by EWS public keys."
                .to_string());
        }
        if private_key.is_some_and(|s| !s.is_empty()) {
            return Err("Private key is not allowed on IACS assets. \
                 Authentication is handled by EWS public keys."
                .to_string());
        }
        if passphrase.is_some_and(|s| !s.is_empty()) {
            return Err("Passphrase is not allowed on IACS assets. \
                 Authentication is handled by EWS public keys."
                .to_string());
        }
    }

    Ok(())
}

/// Validate that the credential fields required by the FA `ASS-02`
/// (SSH) and `ASS-03` (RDP) acceptance criteria are actually present.
///
/// `validate_auth_inputs` only catches **forbidden** combinations (e.g.
/// RDP + private key); this helper catches the dual case of
/// **missing** credentials, which `build_connection_config` would
/// otherwise silently drop because every credential field is optional
/// at the JSON layer.
///
/// Per FA §4.4:
///
/// - `ASS-03` (RDP): a row is only operational when it carries a
///   non-empty `password`. Without it, the proxy will either fail the
///   first NLA handshake confusingly or — worse — succeed against an
///   anonymous-allow host, creating an audit gap.
/// - `ASS-02` (SSH): a row needs *either* a non-empty `password` (when
///   `auth_type=password`) *or* a non-empty `private_key` (when
///   `auth_type=private_key`). The default `auth_type` when absent is
///   `password`.
///
/// Trimmed-empty values count as missing on purpose: a single space
/// is never a usable secret and accepting it would let an operator
/// bypass the check by accident.
pub(crate) fn validate_required_credentials(
    asset_type: crate::models::asset::AssetType,
    auth_type: Option<&str>,
    password: Option<&str>,
    private_key: Option<&str>,
    ssh_key_source: Option<&str>,
    public_key: Option<&str>,
) -> Result<(), String> {
    use crate::models::asset::AssetType;

    let is_blank = |o: Option<&str>| o.map(str::trim).is_none_or(str::is_empty);

    match asset_type {
        AssetType::Rdp => {
            if is_blank(password) {
                return Err("Password is required for RDP assets (ASS-03).".to_string());
            }
        }
        AssetType::Ssh => {
            // The form omits `auth_type` only on RDP; an SSH submit
            // without it is a tampered request, but treat it as the
            // documented default for backwards compatibility rather
            // than 500-ing the operator.
            let mode = auth_type.unwrap_or("password");
            match mode {
                "password" => {
                    if is_blank(password) {
                        return Err("Password is required for SSH assets when authentication \
                             type is 'password' (ASS-02)."
                            .to_string());
                    }
                }
                "ssh_key" => {
                    // `generated` source: vauban-web mints the key pair
                    // server-side, so no key material is submitted. EVERY
                    // other source -- the canonical `existing` import AND
                    // any tampered/unknown value -- requires the operator
                    // to paste BOTH halves: the public key (stored in
                    // clear) and the private key (sealed in the vault).
                    // Anchoring on `!= "generated"` (rather than
                    // `== "existing"`) is deliberate: a forged
                    // `ssh_key_source=bogus` must NOT slip past the
                    // key-material requirement. The handler's
                    // `verify_public_private_pair` is the second line of
                    // defence; this is the first.
                    let source = ssh_key_source.unwrap_or("existing");
                    if source != "generated" {
                        if is_blank(private_key) {
                            return Err(
                                "Private key is required when importing an existing SSH key \
                                 pair (ASS-02)."
                                    .to_string(),
                            );
                        }
                        if is_blank(public_key) {
                            return Err(
                                "Public key is required when importing an existing SSH key \
                                 pair (ASS-02)."
                                    .to_string(),
                            );
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "Unknown SSH authentication type '{}'. Expected 'password' or 'ssh_key'.",
                        other
                    ));
                }
            }
        }
        // IACS assets do NOT require any credentials on the asset row
        // (the EWS holds the SSH key pair; Vauban only stores the
        // public half on `ews.public_key`). The `validate_auth_inputs`
        // counterpart already rejects tampered credential fields, so
        // this branch is intentionally a no-op.
        AssetType::IacsModbus
        | AssetType::IacsOpcua
        | AssetType::IacsProfinet
        | AssetType::IacsIec104
        | AssetType::IacsEnip
        | AssetType::IacsBacnetSc
        | AssetType::IacsDnp3
        | AssetType::IacsIec61850
        | AssetType::IacsTcp
        | AssetType::Mcp => {}
        // The proxy signs in to the engine with this password; the
        // developer's client sends none.
        AssetType::Mysql | AssetType::Postgres => {
            if is_blank(password) {
                return Err("Password of the SQL role is required for SQL assets.".to_string());
            }
        }
    }

    Ok(())
}

/// Build connection_config JSON from credential form fields.
///
/// Protocol-aware: the shape of the resulting JSON depends on
/// `asset_type` so the persisted blob never contains keys that the
/// matching proxy would not consume.
///
/// - `Ssh` -> may contain `username`, `auth_type`, `password` (when
///   `auth_type=password`), `private_key` + `passphrase` (when
///   `auth_type=private_key`). `domain` is ignored.
/// - `Rdp` -> may contain `username`, `password`, `domain`. The
///   `auth_type`, `private_key` and `passphrase` arguments are ignored
///   on purpose: callers should have rejected those upstream via
///   `validate_auth_inputs`, and accepting them here would only
///   re-introduce the SEC-11 carryover risk.
///
/// When the `vault_client` is wired in, credential fields are
/// encrypted at rest via `encrypt_connection_config` after this helper
/// returns.
#[allow(clippy::too_many_arguments)]
/// Canonical, closed-set wire form of an RDP NLA auth-mode string, for
/// WRITING `connection_config`: an unknown / absent value collapses to
/// `ntlm`, so no arbitrary string ever lands on the row.
///
/// This is not the validation. The handlers refuse an unknown mode first
/// ([`crate::services::rdp_auth_mode::resolve`]); by the time a value
/// reaches this function it is canonical, blank, or read back from a
/// stored row.
pub(crate) fn normalize_rdp_auth_mode(mode: Option<&str>) -> String {
    mode.map(str::trim)
        .and_then(shared::messages::RdpAuthMode::parse)
        .unwrap_or_default()
        .as_str()
        .to_string()
}

/// Store the MCP upstream SPKI pin from the asset form
/// (`connection_config.mcp_upstream_tls_spki`). Blank keeps the stored
/// value. Sessions and discover refuse an MCP asset without a pin (ADR 010).
pub(crate) fn apply_mcp_tls_spki(
    config: &mut serde_json::Value,
    input: Option<&str>,
) -> Result<(), String> {
    use base64::Engine as _;
    let Some(pin) = input.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let digest = pin
        .strip_prefix("SHA256:")
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok());
    if digest.is_none_or(|d| d.len() != 32) {
        return Err(
            "MCP upstream TLS pin must be SHA256:<base64> of the server SPKI (32 bytes)"
                .to_string(),
        );
    }
    if let Some(obj) = config.as_object_mut() {
        let flag = TrustAnchorFlag::McpServerCertMismatch;
        if obj.get(flag.pin_key()).and_then(Value::as_str) != Some(pin) {
            // Another certificate is accepted: what was refused is past.
            obj.remove(flag.key());
        }
        obj.insert(
            "mcp_upstream_tls_spki".to_string(),
            serde_json::Value::String(pin.to_string()),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_connection_config(
    asset_type: crate::models::asset::AssetType,
    username: Option<&str>,
    auth_type: Option<&str>,
    password: Option<&str>,
    private_key: Option<&str>,
    passphrase: Option<&str>,
    domain: Option<&str>,
    ssh_key_source: Option<&str>,
    ssh_public_key: Option<&str>,
    rdp_auth_mode: Option<&str>,
) -> serde_json::Value {
    use crate::models::asset::AssetType;

    let mut config = serde_json::Map::new();

    if let Some(u) = username.filter(|s| !s.trim().is_empty()) {
        config.insert(
            "username".to_string(),
            serde_json::Value::String(u.trim().to_string()),
        );
    }

    match asset_type {
        AssetType::Ssh => {
            if let Some(at) = auth_type.filter(|s| !s.trim().is_empty()) {
                config.insert(
                    "auth_type".to_string(),
                    serde_json::Value::String(at.to_string()),
                );

                match at {
                    "password" => {
                        if let Some(p) = password.filter(|s| !s.is_empty()) {
                            config.insert(
                                "password".to_string(),
                                serde_json::Value::String(p.to_string()),
                            );
                        }
                    }
                    "ssh_key" => {
                        // `ssh_public_key` is clear OpenSSH text and is the
                        // ONLY half ever shown back to the UI. The private
                        // key + passphrase are inserted in clear here and
                        // sealed downstream by `encrypt_connection_config`.
                        // Normalise to the closed {generated, existing}
                        // set so a tampered request can never persist an
                        // arbitrary `ssh_key_source` string on the row.
                        let source = if ssh_key_source.map(str::trim) == Some("generated") {
                            "generated"
                        } else {
                            "existing"
                        };
                        config.insert(
                            "ssh_key_source".to_string(),
                            serde_json::Value::String(source.to_string()),
                        );
                        if source == "generated" {
                            // UX flag for the "Push public key" button.
                            config.insert(
                                "ssh_pubkey_pushed".to_string(),
                                serde_json::Value::Bool(false),
                            );
                        }
                        if let Some(pub_key) = ssh_public_key.filter(|s| !s.trim().is_empty()) {
                            config.insert(
                                "ssh_public_key".to_string(),
                                serde_json::Value::String(pub_key.trim().to_string()),
                            );
                        }
                        if let Some(pk) = private_key.filter(|s| !s.is_empty()) {
                            config.insert(
                                "private_key".to_string(),
                                serde_json::Value::String(pk.to_string()),
                            );
                        }
                        if let Some(pp) = passphrase.filter(|s| !s.is_empty()) {
                            config.insert(
                                "passphrase".to_string(),
                                serde_json::Value::String(pp.to_string()),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        AssetType::Rdp => {
            // RDP only knows username + password (+ optional Windows
            // domain). `auth_type`, `private_key`, `passphrase` are
            // intentionally dropped here as a defence-in-depth layer
            // behind `validate_auth_inputs` -- a tampered request that
            // bypassed validation still cannot persist SSH key material
            // on an RDP row.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                config.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
            if let Some(d) = domain.filter(|s| !s.trim().is_empty()) {
                config.insert(
                    "domain".to_string(),
                    serde_json::Value::String(d.trim().to_string()),
                );
            }
            // NLA auth mode: normalise to the closed set of
            // `RdpAuthMode` (default ntlm) so a
            // tampered request cannot persist an arbitrary string.
            config.insert(
                "rdp_auth_mode".to_string(),
                serde_json::Value::String(normalize_rdp_auth_mode(rdp_auth_mode)),
            );
        }
        // IACS assets carry NO per-asset credentials -- authentication
        // is handled by EWS public keys (see `ews` table). Any
        // password / private_key / domain field on a tampered request
        // is silently dropped here.
        AssetType::IacsModbus
        | AssetType::IacsOpcua
        | AssetType::IacsProfinet
        | AssetType::IacsIec104
        | AssetType::IacsEnip
        | AssetType::IacsBacnetSc
        | AssetType::IacsDnp3
        | AssetType::IacsIec61850
        | AssetType::IacsTcp => {}
        AssetType::Mcp => {
            config.insert(
                "auth_type".to_string(),
                serde_json::Value::String("none".to_string()),
            );
            config.insert(
                "allowed_tools".to_string(),
                serde_json::Value::Array(Vec::new()),
            );
            // The upstream secret (sent as `Authorization: Bearer`), in
            // clear here, labelled for the asset and encrypted by
            // `encrypt_connection_config`. Key material and a domain are
            // never kept on an MCP row.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                config.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
        }
        // A SQL asset keeps the password of its role, sealed
        // downstream like any other. Its route is not here: it lives
        // in typed columns. Its TLS anchors and its initial database
        // are added by the caller, which holds the route form.
        AssetType::Mysql | AssetType::Postgres => {
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                config.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
        }
    }

    serde_json::Value::Object(config)
}

/// The `password` the connection-config builders get from an asset form.
///
/// An MCP asset's comes only from its own "Upstream secret" field
/// (`mcp_upstream_secret`); the generic Secret field (`ssh_password`) is
/// ignored, so a value typed for SSH or RDP never becomes an upstream
/// bearer. Every other asset type ignores `mcp_upstream_secret`. Blank or
/// spaces only is no value (on edit: keep the stored one). A control
/// character (a line break, for example) cannot travel in an HTTP header
/// and is refused.
pub(crate) fn form_password<'a>(
    asset_type: AssetType,
    ssh_password: Option<&'a str>,
    mcp_upstream_secret: Option<&'a str>,
) -> Result<Option<&'a str>, String> {
    if asset_type != AssetType::Mcp {
        return Ok(ssh_password);
    }
    let Some(secret) = mcp_upstream_secret.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    if secret.chars().any(|c| c.is_control() && c != '\t') {
        return Err(MCP_UPSTREAM_SECRET_CONTROL_CHARS.to_string());
    }
    Ok(Some(secret))
}

/// Refusal of an upstream secret that cannot be sent in a header.
pub const MCP_UPSTREAM_SECRET_CONTROL_CHARS: &str =
    "The upstream secret cannot contain line breaks or other control characters.";

/// Refusal of an upstream secret when no vault can seal it.
pub const MCP_UPSTREAM_SECRET_NEEDS_VAULT: &str =
    "The upstream secret cannot be saved: the vault is not available to seal it.";

/// Refusal of an edit that both types a new upstream secret and removes it.
pub const MCP_UPSTREAM_SECRET_REMOVE_AND_SET: &str =
    "Type a new upstream secret or remove the current one, not both.";

/// The "Remove upstream secret" box of the MCP edit form (`on` when
/// ticked): drops `password` from an MCP asset's `connection_config`.
/// Ticked together with a new secret, the edit is refused. Ignored for
/// every other asset type.
pub(crate) fn apply_mcp_upstream_secret_removal(
    config: &mut serde_json::Value,
    asset_type: AssetType,
    remove: Option<&str>,
    new_secret: Option<&str>,
) -> Result<(), String> {
    if asset_type != AssetType::Mcp || remove.map(str::trim) != Some("on") {
        return Ok(());
    }
    if new_secret.is_some() {
        return Err(MCP_UPSTREAM_SECRET_REMOVE_AND_SET.to_string());
    }
    if let Some(obj) = config.as_object_mut() {
        obj.remove("password");
    }
    Ok(())
}

/// Compute the new `connection_config` for an asset UPDATE, starting
/// from the existing row and overlaying ONLY the fields the operator
/// explicitly re-submitted via the edit form.
///
/// # Why not `build_connection_config` + a narrow patch-back?
///
/// `build_connection_config` was designed for the CREATE flow: it
/// emits a fresh JSON object containing only the fields present on
/// the form. Reusing it for UPDATE forces a "rebuild from scratch
/// then patch back the few fields we care about" pattern, which is
/// fundamentally fragile: every field that the edit form does NOT
/// re-render (today: the entire SSH host-key state — `ssh_host_key`,
/// `ssh_host_key_fingerprint`, `ssh_host_key_mismatch`) is silently
/// dropped on every edit.
///
/// In security terms this destroys host-key pinning (next connection
/// re-pins whatever the server offers, defeating the TOFU guarantee)
/// AND clears any `ssh_host_key_mismatch=true` block previously set
/// by `verify_ssh_host_key` on a suspected MITM — without
/// confirmation, without audit, even when the operator only meant
/// to fix a typo in the description. See GitHub issue #20.
///
/// The fix here is structural: start from `existing` and overlay,
/// instead of build-from-scratch and patch-back. Any field absent
/// from the form (whether because we don't render it today, or
/// because a future schema migration adds a new key) round-trips
/// untouched by construction.
///
/// # Form-field semantics (matches `asset_edit.html`)
///
/// - `username`, `auth_type`: **present-but-empty ⇒ keep existing**
///   (option A; the form always renders these inputs).
/// - `password`, `private_key`, `passphrase`: **present-but-empty ⇒
///   keep existing** (option A; the stored ciphertext is never
///   round-tripped through the browser, so the input is intentionally
///   rendered blank with a "Leave blank to keep current" hint).
/// - `domain` (RDP): **`Some("")` ⇒ clear it** (it's a regular text
///   input the operator can deliberately empty to remove a domain);
///   **`None` ⇒ keep existing** (defensive: a non-browser client
///   may not send the field at all).
///
/// # Cross-protocol cleanup (defense in depth)
///
/// - SSH ⇒ strip `domain` (RDP-only).
/// - RDP ⇒ strip `auth_type`, `private_key`, `passphrase` (SSH-only).
///
/// This mirrors the protocol-purity guarantee `build_connection_config`
/// provided behind `validate_auth_inputs`: a tampered request that
/// smuggles cross-protocol fields cannot persist them.
///
/// # Encryption
///
/// Plaintext credentials inserted here are encrypted downstream by
/// `encrypt_connection_config`; existing ciphertext copied from
/// `existing` round-trips untouched via `is_vault_envelope`, so a
/// description-only edit does not re-encrypt (and therefore does not
/// rotate) any credential.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_updated_connection_config(
    existing: &serde_json::Value,
    asset_type: crate::models::asset::AssetType,
    username: Option<&str>,
    auth_type: Option<&str>,
    password: Option<&str>,
    private_key: Option<&str>,
    passphrase: Option<&str>,
    domain: Option<&str>,
    ssh_key_source: Option<&str>,
    ssh_public_key: Option<&str>,
    rdp_auth_mode: Option<&str>,
) -> serde_json::Value {
    use crate::models::asset::AssetType;

    // Start from the existing config so any field NOT mentioned below
    // (notably `ssh_host_key`, `ssh_host_key_fingerprint`,
    // `ssh_host_key_mismatch`, the VAU-001 RDP cert-pinning keys
    // `rdp_server_cert_fingerprint`, `rdp_server_cert_spki`,
    // `rdp_server_cert_mismatch`, plus any forward-compat keys we don't
    // yet know about) round-trips untouched.
    let mut obj = existing.as_object().cloned().unwrap_or_default();

    let trimmed_nonempty = |o: Option<&str>| {
        o.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    // username: option A (blank or absent ⇒ keep existing).
    if let Some(u) = trimmed_nonempty(username) {
        obj.insert("username".to_string(), serde_json::Value::String(u));
    }

    match asset_type {
        AssetType::Ssh => {
            // RDP-only field must not exist on an SSH row.
            obj.remove("domain");

            // auth_type: option A.
            if let Some(at) = trimmed_nonempty(auth_type) {
                obj.insert("auth_type".to_string(), serde_json::Value::String(at));
            }

            // Effective auth_type after the overlay: drive the
            // cross-mode cleanup (switching password <-> ssh_key must
            // not leave dormant secrets of the other mode on the row).
            let effective_auth = obj
                .get("auth_type")
                .and_then(|v| v.as_str())
                .unwrap_or("password")
                .to_string();

            // password / private_key / passphrase: option A.
            // Non-empty values are inserted as plaintext here and
            // encrypted downstream by `encrypt_connection_config`.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                obj.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
            if let Some(pk) = private_key.filter(|s| !s.is_empty()) {
                obj.insert(
                    "private_key".to_string(),
                    serde_json::Value::String(pk.to_string()),
                );
            }
            if let Some(pp) = passphrase.filter(|s| !s.is_empty()) {
                obj.insert(
                    "passphrase".to_string(),
                    serde_json::Value::String(pp.to_string()),
                );
            } else if private_key.is_some_and(|s| !s.is_empty()) {
                // A new private key came without one: the stored
                // passphrase opened the key it replaces.
                obj.remove("passphrase");
            }

            // ssh_key_source / ssh_public_key: option A. Normalise the
            // source to the closed {generated, existing} set so a tampered
            // edit cannot persist an arbitrary string.
            if let Some(src) = trimmed_nonempty(ssh_key_source) {
                let normalised = if src == "generated" {
                    "generated"
                } else {
                    "existing"
                };
                obj.insert(
                    "ssh_key_source".to_string(),
                    serde_json::Value::String(normalised.to_string()),
                );
            }
            if let Some(pubk) = trimmed_nonempty(ssh_public_key) {
                // Rotating the public key invalidates the "pushed to
                // target" state: the freshly stored key is NOT yet in the
                // target's authorized_keys, so the operator must push it
                // again. Reset the flag when the key actually changes
                // (a description-only edit overlays no public key and
                // therefore preserves the flag).
                let prev_pubkey = obj
                    .get("ssh_public_key")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if prev_pubkey.as_deref() != Some(pubk.as_str()) {
                    obj.insert(
                        "ssh_pubkey_pushed".to_string(),
                        serde_json::Value::Bool(false),
                    );
                }
                obj.insert(
                    "ssh_public_key".to_string(),
                    serde_json::Value::String(pubk),
                );
            }

            // Cross-mode cleanup: strip the unused mode's secrets so a
            // mode switch never carries a dormant credential.
            if effective_auth == "ssh_key" {
                obj.remove("password");
            } else {
                obj.remove("private_key");
                obj.remove("passphrase");
                obj.remove("ssh_public_key");
                obj.remove("ssh_key_source");
                obj.remove("ssh_pubkey_pushed");
            }
        }
        AssetType::Rdp => {
            // SSH-only fields must not exist on an RDP row.
            obj.remove("auth_type");
            obj.remove("private_key");
            obj.remove("passphrase");
            obj.remove("ssh_public_key");
            obj.remove("ssh_key_source");
            obj.remove("ssh_pubkey_pushed");

            // password: option A.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                obj.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }

            // domain: `Some("")` ⇒ clear; `None` ⇒ keep existing.
            if let Some(d) = domain {
                let trimmed = d.trim();
                if trimmed.is_empty() {
                    obj.remove("domain");
                } else {
                    obj.insert(
                        "domain".to_string(),
                        serde_json::Value::String(trimmed.to_string()),
                    );
                }
            }

            // rdp_auth_mode: option A (blank or absent ⇒ keep existing,
            // defaulting to ntlm when the row predates this field). A
            // present value is normalised to the closed set.
            if let Some(mode) = rdp_auth_mode.map(str::trim).filter(|s| !s.is_empty()) {
                obj.insert(
                    "rdp_auth_mode".to_string(),
                    serde_json::Value::String(normalize_rdp_auth_mode(Some(mode))),
                );
            } else if !obj.contains_key("rdp_auth_mode") {
                obj.insert(
                    "rdp_auth_mode".to_string(),
                    serde_json::Value::String(normalize_rdp_auth_mode(None)),
                );
            }
        }
        // IACS assets carry no per-asset credentials at this stage
        // (auth lives on `ews.public_key` and the EWS owns its private
        // half). Strip every credential / domain field that may have
        // sneaked in via a tampered form, and leave the rest of
        // `connection_config` (free-form metadata, host-key pinning if
        // ever introduced) untouched.
        AssetType::IacsModbus
        | AssetType::IacsOpcua
        | AssetType::IacsProfinet
        | AssetType::IacsIec104
        | AssetType::IacsEnip
        | AssetType::IacsBacnetSc
        | AssetType::IacsDnp3
        | AssetType::IacsIec61850
        | AssetType::IacsTcp => {
            obj.remove("auth_type");
            obj.remove("password");
            obj.remove("private_key");
            obj.remove("passphrase");
            obj.remove("domain");
            obj.remove("ssh_public_key");
            obj.remove("ssh_key_source");
            obj.remove("ssh_pubkey_pushed");
        }
        AssetType::Mcp => {
            obj.remove("auth_type");
            obj.remove("private_key");
            obj.remove("passphrase");
            obj.remove("domain");
            obj.remove("ssh_public_key");
            obj.remove("ssh_key_source");
            obj.remove("ssh_pubkey_pushed");

            // The upstream secret: option A (blank keeps the stored one).
            // A new value goes in clear and is sealed for the asset by
            // `encrypt_connection_config`.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                obj.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
        }
        AssetType::Mysql | AssetType::Postgres => {
            // Keys of other protocols must not exist on a SQL row.
            obj.remove("auth_type");
            obj.remove("private_key");
            obj.remove("passphrase");
            obj.remove("domain");
            obj.remove("ssh_public_key");
            obj.remove("ssh_key_source");
            obj.remove("ssh_pubkey_pushed");
            obj.remove("rdp_auth_mode");

            // password: option A (blank or absent keeps the stored one).
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                obj.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
        }
    }

    serde_json::Value::Object(obj)
}

/// Encrypt credential fields in a connection_config JSON via vault.
///
/// Encrypts the `CREDENTIAL_FIELDS` in-place. Non-credential fields
/// (username, auth_type, host_key, etc.) are left as-is.
///
/// Every secret is encrypted in the domain of its protocol, behind a label
/// that names the asset and what the secret is for ([`labelled`], ADR 016):
/// the proxy of the protocol alone opens it, and uses it for this asset alone.
/// An SSH secret is encrypted a second time for the SQL proxy, which signs in
/// to an SSH gateway and is refused what the SSH proxy opens. A field this type
/// of asset does not use is removed: no proxy would open it.
pub(crate) async fn encrypt_connection_config(
    vault: &crate::ipc::VaultCryptoClient,
    config: &mut serde_json::Value,
    asset_type: AssetType,
    asset_uuid: &uuid::Uuid,
) -> crate::error::AppResult<()> {
    let asset_id = asset_uuid.to_string();
    let Some(obj) = config.as_object_mut() else {
        return Ok(());
    };
    for field in CREDENTIAL_FIELDS {
        let Some(Value::String(val)) = obj.get(field) else {
            continue;
        };
        if val.is_empty() || is_vault_envelope(val) {
            continue;
        }
        let mut writes = Vec::new();
        if let Some((domain, text)) = labelled(asset_type, field, &asset_id, val) {
            writes.push((field, vault.encrypt(domain, &text).await?));
            let copy = SSH_FIELDS.iter().find(|(f, _, _)| *f == field);
            if let Some((_, copy, _)) = copy.filter(|_| asset_type == AssetType::Ssh) {
                writes.push((*copy, vault.encrypt(DOMAIN_GATEWAY, &text).await?));
            }
        }
        if let Some(Value::String(mut clear)) = obj.remove(field) {
            zeroize::Zeroize::zeroize(&mut clear);
        }
        for (name, ciphertext) in writes {
            obj.insert(name.to_string(), Value::String(ciphertext));
        }
    }
    Ok(())
}

/// The vault domain of a credential field of an asset, and the text to
/// encrypt there. `None` for a field this type of asset does not use.
pub(crate) fn labelled(
    asset_type: AssetType,
    field: &str,
    asset_uuid: &str,
    secret: &str,
) -> Option<(&'static str, zeroize::Zeroizing<String>)> {
    use shared::mcp_secret::{McpSecretKind, label as mcp_label};
    let mcp = |kind| Some((DOMAIN_MCP, mcp_label(kind, asset_uuid, secret)?));
    let (domain, used_for) = match (asset_type, field) {
        (AssetType::Mcp, "password") => return mcp(McpSecretKind::Bearer),
        (AssetType::Mcp, crate::services::mcp_identity_key::SIGNING_KEY_FIELD) => {
            return mcp(McpSecretKind::IdentityKey);
        }
        (AssetType::Ssh, "password") => (DOMAIN_SSH, SecretUse::SshPassword),
        (AssetType::Ssh, "private_key") => (DOMAIN_SSH, SecretUse::SshPrivateKey),
        (AssetType::Ssh, "passphrase") => (DOMAIN_SSH, SecretUse::SshPassphrase),
        (AssetType::Rdp, "password") => (DOMAIN_RDP, SecretUse::RdpPassword),
        (AssetType::Mysql | AssetType::Postgres, "password") => {
            (DOMAIN_SQL, SecretUse::SqlPassword)
        }
        _ => return None,
    };
    Some((
        domain,
        shared::asset_secret::label(used_for, asset_uuid, secret)?,
    ))
}

/// Store the hop-2 transport of an MCP asset. Blank keeps the stored
/// value; anything but `tunnel` is `direct`.
pub(crate) fn apply_mcp_transport(
    config: &mut serde_json::Value,
    asset_type: AssetType,
    raw: Option<&str>,
) {
    if asset_type != AssetType::Mcp {
        return;
    }
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let Some(obj) = config.as_object_mut() else {
        return;
    };
    let transport = if raw == "tunnel" { "tunnel" } else { "direct" };
    obj.insert(
        "transport".to_string(),
        serde_json::Value::String(transport.to_string()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    const STORED: &str = "v1:c3RvcmVkLWJ5LXRoZS12YXVsdA==";

    fn request(value: Value) -> CredentialsRequest {
        serde_json::from_value(value).expect("credentials block")
    }

    fn apply(asset_type: AssetType, stored: &Value, value: Value) -> Result<Value, String> {
        request(value).apply(asset_type, "srv01.contoso.com", stored)
    }

    #[test]
    fn attack_an_envelope_is_rejected_on_every_secret() {
        for block in [
            json!({ "password": STORED }),
            json!({ "password": format!(" {STORED} ") }),
            json!({ "private_key": STORED, "public_key": "ssh-ed25519 AAAA" }),
            json!({ "private_key": "x", "public_key": "y", "passphrase": STORED }),
        ] {
            let error = apply(AssetType::Ssh, &json!({}), block).expect_err("refused");
            assert_eq!(error, ENVELOPE_REFUSED_MESSAGE);
        }
    }

    #[test]
    fn a_secret_of_another_protocol_is_rejected() {
        for (asset_type, block) in [
            (AssetType::Rdp, json!({ "private_key": "x" })),
            (AssetType::Rdp, json!({ "auth_type": "ssh_key" })),
            (AssetType::Mysql, json!({ "username": "root" })),
            (AssetType::Postgres, json!({ "passphrase": "x" })),
            (AssetType::Mcp, json!({ "password": "x" })),
            (AssetType::IacsModbus, json!({ "password": "x" })),
        ] {
            let error = apply(asset_type, &json!({}), block).expect_err("refused");
            assert!(error.contains("is not accepted on this type"), "{error}");
        }
        assert!(serde_json::from_value::<CredentialsRequest>(json!({ "pasword": "x" })).is_err());
    }

    #[test]
    fn ssh_blocks_are_checked_before_anything_is_generated() {
        let cases = [
            (
                json!({ "password": "p", "private_key": "k" }),
                "not accepted",
            ),
            (
                json!({ "auth_type": "password", "key_source": "generated" }),
                "not accepted",
            ),
            (
                json!({ "key_source": "generated", "private_key": "k" }),
                "no key is sent",
            ),
            (json!({ "key_source": "other" }), "key_source must be"),
            (json!({ "auth_type": "kerberos" }), "auth_type must be"),
            (json!({ "auth_type": "password" }), "Password is required"),
            (json!({ "password": "  " }), "is empty"),
            (json!({ "clear": true, "password": "p" }), "sent alone"),
        ];
        for (block, expected) in cases {
            let error = apply(AssetType::Ssh, &json!({}), block.clone()).expect_err("refused");
            assert!(error.contains(expected), "{block}: {error}");
        }
    }

    #[test]
    fn a_new_key_leaves_nothing_of_the_old_mode() {
        let stored = json!({ "auth_type": "password", "password": STORED, "username": "ops" });
        let next = apply(
            AssetType::Ssh,
            &stored,
            json!({ "key_source": "generated" }),
        )
        .expect("generated");
        assert!(next.get("password").is_none());
        assert_eq!(next["auth_type"], "ssh_key");
        assert!(
            next["ssh_public_key"]
                .as_str()
                .is_some_and(|k| k.ends_with("ops@srv01.contoso.com"))
        );
        assert!(!keeps_a_stored_secret(&stored, &next));
        // Sent again, it is another pair.
        let again = apply(AssetType::Ssh, &next, json!({ "key_source": "generated" }))
            .expect("generated again");
        assert_ne!(next["private_key"], again["private_key"]);
    }

    #[test]
    fn a_new_private_key_drops_the_passphrase_of_the_old_one() {
        let pair = KeyPair::generate(None, "srv01.contoso.com").expect("pair");
        let stored = json!({
            "auth_type": "ssh_key", "private_key": STORED, "passphrase": STORED,
            "ssh_public_key": "ssh-ed25519 AAAA",
        });
        let next = apply(
            AssetType::Ssh,
            &stored,
            json!({ "private_key": pair.private_key, "public_key": pair.public_key }),
        )
        .expect("imported");
        assert!(next.get("passphrase").is_none());
        assert!(!keeps_a_stored_secret(&stored, &next));
    }

    /// Both files pasted in the field of the public one: the pair
    /// matches, and the private half would be stored as a comment.
    #[test]
    fn attack_a_private_key_in_the_public_field_is_rejected() {
        let pair = KeyPair::generate(None, "srv01.contoso.com").expect("pair");
        for public_key in [
            format!("{}\n{}", pair.public_key, pair.private_key),
            format!(
                "{} {}",
                pair.public_key,
                pair.private_key.replace('\n', " ")
            ),
            format!("{}\nssh-ed25519 AAAA", pair.public_key),
        ] {
            let error = apply(
                AssetType::Ssh,
                &json!({}),
                json!({ "private_key": pair.private_key, "public_key": public_key }),
            )
            .expect_err("refused");
            assert!(
                !error.contains("AAAA") && !error.contains("BEGIN"),
                "{error}"
            );
        }
        // The line break that ends a file is not one of them.
        assert!(
            KeyPair::import(&format!("{}\n", pair.public_key), &pair.private_key, None).is_ok()
        );
    }

    #[test]
    fn attack_errors_about_a_key_quote_nothing_of_it() {
        let marker = "S3cr3tMarker";
        for (private_key, public_key) in [
            (marker.to_string(), format!("ssh-ed25519 {marker}")),
            (
                format!(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n{marker}\n-----END OPENSSH PRIVATE KEY-----"
                ),
                KeyPair::generate(None, "h").expect("pair").public_key,
            ),
        ] {
            let error = KeyPair::import(&public_key, &private_key, Some(marker))
                .err()
                .expect("refused");
            assert!(!error.contains(marker), "{error}");
        }
    }

    #[test]
    fn an_account_that_does_not_fit_is_rejected() {
        for username in ["x".repeat(101), "ops\nx".to_string(), "a\0".to_string()] {
            for asset_type in [AssetType::Ssh, AssetType::Rdp] {
                let error = apply(asset_type, &json!({}), json!({ "username": username }))
                    .expect_err("refused");
                assert!(error.contains("credentials.username"), "{error}");
            }
        }
    }

    #[test]
    fn clearing_keeps_what_is_not_a_credential() {
        let stored = json!({
            "auth_type": "ssh_key", "private_key": STORED, "passphrase": STORED,
            "ssh_public_key": "k", "ssh_key_source": "existing", "ssh_pubkey_pushed": true,
            "username": "ops", "ssh_host_key": "pin",
        });
        for asset_type in [
            AssetType::Ssh,
            AssetType::Mcp,
            AssetType::Mysql,
            AssetType::Rdp,
        ] {
            assert_eq!(
                apply(asset_type, &stored, json!({ "clear": true })).expect("cleared"),
                json!({ "username": "ops", "ssh_host_key": "pin" })
            );
        }
    }

    #[test]
    fn debug_names_the_fields_and_no_value() {
        let text = format!(
            "{:?}",
            request(json!({ "username": "ops", "password": "S3cr3t", "clear": false }))
        );
        assert_eq!(text, "CredentialsRequest(<fields: username, password>)");
    }

    #[tokio::test]
    async fn attack_a_secret_without_a_vault_is_rejected() {
        let stored = json!({ "password": STORED, "username": "a" });
        // Nothing new: no vault is needed.
        let mut same = json!({ "password": STORED, "username": "b" });
        assert!(
            seal(
                None,
                &mut same,
                &stored,
                (AssetType::Ssh, &uuid::Uuid::nil())
            )
            .await
            .is_ok()
        );
        let mut new = json!({ "password": "clear" });
        assert!(matches!(
            seal(
                None,
                &mut new,
                &stored,
                (AssetType::Ssh, &uuid::Uuid::nil())
            )
            .await,
            Err(AppError::Ipc(_))
        ));
        // An envelope that is not the stored one is not taken for it.
        let mut forged = json!({ "password": "v1:Zm9yZ2VkLWVudmVsb3BlLXZhbHVl" });
        assert!(matches!(
            seal(
                None,
                &mut forged,
                &stored,
                (AssetType::Ssh, &uuid::Uuid::nil())
            )
            .await,
            Err(AppError::Validation(_))
        ));
        // A row written in clear long ago is still editable.
        let old = json!({ "password": "clear" });
        assert!(
            seal(
                None,
                &mut old.clone(),
                &old,
                (AssetType::Ssh, &uuid::Uuid::nil())
            )
            .await
            .is_ok()
        );
    }

    /// The copy of an SSH secret for the SQL proxy follows it: kept with it,
    /// gone with it, and never taken from what is asked to be stored.
    #[tokio::test]
    async fn attack_a_forged_gateway_copy_is_rejected() {
        let asset = uuid::Uuid::nil();
        let stored = json!({
            "password": STORED, "gateway_password": "v1:Q09QWQ==", "credential_format": 2,
        });
        for (asset_type, asked, want) in [
            // Kept, whatever is said of the copy.
            (
                AssetType::Ssh,
                json!({ "password": STORED, "gateway_password": "v1:Zm9yZ2Vk" }),
                Some("v1:Q09QWQ=="),
            ),
            (
                AssetType::Ssh,
                json!({ "password": STORED }),
                Some("v1:Q09QWQ=="),
            ),
            // Gone.
            (
                AssetType::Ssh,
                json!({ "gateway_password": "v1:Q09QWQ==" }),
                None,
            ),
            // Another field, another protocol.
            (
                AssetType::Ssh,
                json!({ "password": STORED, "gateway_private_key": "v1:Zm9yZ2Vk" }),
                Some("v1:Q09QWQ=="),
            ),
            (
                AssetType::Rdp,
                json!({ "password": STORED, "gateway_password": "v1:Q09QWQ==" }),
                None,
            ),
        ] {
            let mut config = asked.clone();
            seal(None, &mut config, &stored, (asset_type, &asset))
                .await
                .expect("nothing new");
            assert_eq!(
                config.get("gateway_password").and_then(Value::as_str),
                want,
                "{asked}"
            );
            assert!(config.get("gateway_private_key").is_none(), "{asked}");
        }
    }

    #[test]
    fn every_part_of_a_destination_counts() {
        let config = json!({
            "db_tls_ca_pem": "ca", "db_tls_cert_pin": "pin", "domain": "contoso.com",
            "rdp_auth_mode": "kerberos", "transport": "direct",
            "mcp_upstream_tls_spki": "SHA256:a",
        });
        let route = (Some("ssh_tls".to_string()), Some(1), Some("db".to_string()));
        let base = |asset_type| Destination::new(asset_type, "h", 1, route.clone(), &config);
        let sql = AssetType::Postgres;
        assert_ne!(
            base(sql),
            Destination::new(sql, "h2", 1, route.clone(), &config)
        );
        assert_ne!(
            base(sql),
            Destination::new(sql, "h", 2, route.clone(), &config)
        );
        for other in [
            (
                Some("direct_tls".to_string()),
                Some(1),
                Some("db".to_string()),
            ),
            (Some("ssh_tls".to_string()), Some(2), Some("db".to_string())),
            (
                Some("ssh_tls".to_string()),
                Some(1),
                Some("evil".to_string()),
            ),
        ] {
            assert_ne!(base(sql), Destination::new(sql, "h", 1, other, &config));
        }
        for (asset_type, key, value) in [
            (sql, shared::db_mandate::CONFIG_TLS_CA_PEM, "other"),
            (sql, shared::db_mandate::CONFIG_TLS_CERT_PIN, "other"),
            (AssetType::Rdp, "domain", "fabrikam.com"),
            (AssetType::Rdp, "rdp_auth_mode", "ntlm"),
            (AssetType::Mcp, "transport", "tunnel"),
            (AssetType::Mcp, "mcp_upstream_tls_spki", "SHA256:b"),
        ] {
            let mut changed = config.clone();
            changed[key] = json!(value);
            assert_ne!(
                base(asset_type),
                Destination::new(asset_type, "h", 1, route.clone(), &changed),
                "{key}"
            );
        }
        // What does not redirect does not count.
        let mut same = config.clone();
        same["username"] = json!("other");
        assert_eq!(base(sql), Destination::new(sql, "h", 1, route, &same));
    }

    #[test]
    fn forgetting_pins_leaves_none_of_the_two() {
        let mut config = json!({
            "ssh_host_key": "k", "ssh_host_key_fingerprint": "f", "ssh_host_key_mismatch": true,
            "rdp_server_cert_spki": "k", "rdp_server_cert_fingerprint": "f",
            "rdp_server_cert_mismatch": true, "username": "ops",
        });
        forget_pins(&mut config);
        assert_eq!(config, json!({ "username": "ops" }));
    }

    #[test]
    fn mcp_settings_are_checked_and_only_for_mcp() {
        let pin = format!("SHA256:{}=", "A".repeat(43));
        let mut config = json!({});
        apply_mcp_settings(&mut config, AssetType::Mcp, Some("tunnel"), Some(&pin))
            .expect("accepted");
        assert_eq!(
            config,
            json!({ "transport": "tunnel", "mcp_upstream_tls_spki": pin })
        );
        for (asset_type, transport, spki) in [
            (AssetType::Mcp, Some("udp"), None),
            (AssetType::Mcp, None, Some("md5:x")),
            (AssetType::Ssh, Some("direct"), None),
            (AssetType::Ssh, None, Some(pin.as_str())),
        ] {
            assert!(apply_mcp_settings(&mut json!({}), asset_type, transport, spki).is_err());
        }
    }

    proptest! {
        /// Whatever is stored and whatever is sent, a stored secret is
        /// either still there, and reported, or gone; and no mode keeps
        /// the secret of the other.
        #[test]
        fn a_partial_update_never_hides_a_stored_secret(
            stored_password in any::<bool>(),
            stored_key in any::<bool>(),
            stored_passphrase in any::<bool>(),
            username in proptest::option::of("[a-z]{1,8}"),
            password in proptest::option::of("[ -~]{1,12}"),
            asset_type in prop::sample::select(vec![
                AssetType::Ssh, AssetType::Rdp, AssetType::Mysql, AssetType::Postgres,
            ]),
            clear in any::<bool>(),
        ) {
            let mut stored = json!({ "auth_type": if stored_key { "ssh_key" } else { "password" } });
            for (set, key) in [
                (stored_password, "password"),
                (stored_key, "private_key"),
                (stored_passphrase, "passphrase"),
            ] {
                if set { stored[key] = json!(STORED); }
            }
            let sent = CredentialsRequest { username, password, clear, ..Default::default() };
            if let Ok(next) = sent.apply(asset_type, "srv01.contoso.com", &stored) {
                let left = CREDENTIAL_FIELDS.iter().any(|f| next.get(*f) == Some(&json!(STORED)));
                prop_assert_eq!(keeps_a_stored_secret(&stored, &next), left);
                prop_assert!(!(clear && left));
                if asset_type == AssetType::Ssh && next.get("password").is_some() {
                    prop_assert!(next.get("private_key").is_none());
                }
            }
        }
    }

    proptest::proptest! {
        /// A confirmation is asked for what a SQL server is recognized by,
        /// and for nothing else: never for an address.
        #[test]
        fn a_route_change_is_exactly_a_change_of_identity(
            modes in proptest::array::uniform2(0u8..3),
            gateways in proptest::array::uniform2(proptest::option::of(1i32..3)),
            names in proptest::array::uniform2(proptest::option::of("[ab]")),
            cas in proptest::array::uniform2(proptest::option::of("[ab]")),
            pins in proptest::array::uniform2(proptest::option::of("[ab]")),
            hosts in proptest::array::uniform2("[a-z]{1,8}"),
            ports in proptest::array::uniform2(1i32..65536),
        ) {
            let at = |i: usize| {
                let config = json!({
                    shared::db_mandate::CONFIG_TLS_CA_PEM: cas[i],
                    shared::db_mandate::CONFIG_TLS_CERT_PIN: pins[i],
                });
                let route = (Some(modes[i].to_string()), gateways[i], names[i].clone());
                Destination::new(AssetType::Postgres, &hosts[i], ports[i], route, &config)
            };
            let changed = at(0).route_changes(&at(1));
            let differs = [
                modes[0] != modes[1],
                gateways[0] != gateways[1],
                names[0] != names[1],
                cas[0] != cas[1],
                pins[0] != pins[1],
            ];
            proptest::prop_assert_eq!(changed.len(), differs.iter().filter(|d| **d).count());
        }
    }
}
