//! Test of the connection of an asset, from its page and from the API.
//!
//! The destination is the one stored on the asset, and nothing in a
//! request changes it: a test is not a way to reach an address. No
//! session is created, no command and no statement is run. The answer is
//! a code from a closed list, never the text of a target.
//!
//! No database connection is held while a target is awaited: a target
//! that never answers would otherwise keep it, and a few of them would
//! leave none for the rest of the bastion.
//!
//! What is tested depends on the type:
//!
//! | Asset | Test |
//! |---|---|
//! | SSH with a key | authentication with the stored key |
//! | SQL, on its three routes | gateway, TLS and sign-in of the role |
//! | RDP | the certificate presented is the pinned one; **no** sign-in |
//! | SSH with a password, MCP, IACS | none: `unsupported` |

use shared::messages::{AuditEventType, RdpOpenFailure};
use uuid::Uuid;

use crate::AppState;
use crate::error::{AppError, AppResult};
use crate::middleware::api_key::ApiCaller;
use crate::models::asset::{Asset, AssetType, TrustAnchorFlag};

/// Requests to a target one API key may cause per minute.
pub const CONTACTS_PER_KEY_PER_MINUTE: u32 = 30;
/// Tests of one asset per minute, all keys together.
pub const TESTS_PER_ASSET_PER_MINUTE: u32 = 6;
/// What to wait when every test slot of the SQL proxy is taken.
pub const BUSY_RETRY_SECONDS: u64 = 2;

/// Codes of this module; the others are those of the proxies.
pub const CODE_OK: &str = "ok";
pub const CODE_UNSUPPORTED: &str = "unsupported";
pub const CODE_NO_CREDENTIALS: &str = "no_credentials";
pub const CODE_NO_PIN: &str = "no_pinned_identity";
pub const CODE_UNREACHABLE: &str = "unreachable";
/// The SQL proxy runs as many tests as it can already.
pub const CODE_BUSY: &str = "probe_busy";

/// What a code of the route test means, in a sentence an
/// administrator can act on. The code itself is shown beside it.
pub fn route_test_sentence(code: &str) -> &'static str {
    match code {
        "tls_name_mismatch" => {
            "The certificate of the database does not carry the TLS server name of this asset."
        }
        "tls_unknown_issuer" => {
            "The certificate of the database is not signed by an authority this asset trusts. \
             Check the private CA of the asset."
        }
        "tls_pin_mismatch" => {
            "The certificate of the database is not the one pinned on this asset."
        }
        "tls_not_valid_now" => "The certificate of the database is expired or not valid yet.",
        "probe_busy" => "Other tests are running. Try again in a moment.",
        "probe_timeout" | "tls_timeout" | "gateway_timeout" | "broker_timeout"
        | "pg_engine_timeout" | "my_engine_timeout" => {
            "Nothing answered in time. Check the address, the port and the network path."
        }
        "pg_engine_tls_refused" | "my_engine_tls_refused" => {
            "The database does not offer TLS, which this route requires."
        }
        "pg_engine_refused" | "my_engine_refused" => {
            "The database refused the sign-in of the role. \
             Check the user name, the password and the database of the asset."
        }
        "pg_engine_no_password" | "my_engine_no_password" => {
            "The database asks for a password and this asset has none."
        }
        "pg_engine_auth_method" | "my_engine_auth_method" | "pg_engine_scram" => {
            "The database asks for a sign-in method Vauban does not serve for this role."
        }
        "gateway_invalid_key" => {
            "The SSH gateway did not present the host key pinned on its asset."
        }
        "gateway_authentication_rejected" | "route_gateway_credential" => {
            "The SSH gateway refused the credential of its asset."
        }
        "gateway_channel_refused" => {
            "The SSH gateway refused to open a connection to the database."
        }
        c if c.starts_with("tls_") => "The TLS of the database could not be established.",
        c if c.starts_with("gateway_") => "The SSH gateway could not be reached.",
        c if c.starts_with("broker_") => {
            "The database, or its gateway, could not be reached at its address and port."
        }
        c if c.starts_with("vault_") => "The credential of the asset could not be decrypted.",
        c if c.starts_with("route_") => "The route of this asset could not be used.",
        _ => "The database could not be reached or did not complete the sign-in.",
    }
}

/// A code as the proxy writes them: lower-case letters, digits and
/// underscores. Anything else is not shown.
pub fn shown_code(code: &str) -> &str {
    let plain = !code.is_empty()
        && code.len() <= 48
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if plain { code } else { "unknown" }
}

/// Why a test of an SSH key did not succeed.
#[derive(Debug)]
pub enum SshKeyTestRefusal {
    NoPrivateKey,
    /// The target could be anyone: no key is offered to it.
    NoPinnedHostKey,
    Failed(AppError),
}

/// Authenticate on the target with the stored key, then disconnect. The
/// key travels sealed; the proxy opens it. A target that presents
/// another host key than the pinned one marks the asset, whoever asked.
pub async fn ssh_key(
    state: &AppState,
    proxy: &crate::ipc::ProxySshClient,
    asset: &Asset,
    user_uuid: &str,
    caller_has_assets_manage: bool,
) -> Result<(), SshKeyTestRefusal> {
    let text = |key: &str| {
        asset
            .connection_config
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
    };
    let private_key = text("private_key").ok_or(SshKeyTestRefusal::NoPrivateKey)?;
    let host_key = text("ssh_host_key").ok_or(SshKeyTestRefusal::NoPinnedHostKey)?;
    let asset_uuid = asset.uuid.to_string();
    let identity = crate::ipc::HostKeyFetchIdentity {
        access_client: state.access_client.as_ref(),
        user_uuid,
        asset_uuid: &asset_uuid,
        caller_has_assets_manage,
        probe: false,
    };
    let tested = proxy
        .test_key_auth(
            &asset.hostname,
            asset.port as u16,
            &crate::handlers::web::resolve_ssh_username(asset),
            private_key,
            text("passphrase").map(String::from),
            Some(host_key.to_string()),
            state.supervisor.as_deref(),
            Some(identity),
        )
        .await;
    if let Err(e) = tested {
        tracing::info!(asset_uuid = %asset.uuid, error = %e, "SSH key-based auth test failed");
        if crate::services::ssh_open_failure::of_error(&e)
            == Some(shared::messages::SshOpenFailure::HostKeyMismatch)
        {
            match state.db_pool.get().await {
                Ok(mut conn) => {
                    crate::handlers::web::flag_ssh_host_key_mismatch(
                        &mut conn,
                        asset.uuid,
                        &asset.connection_config,
                    )
                    .await;
                }
                Err(e) => {
                    tracing::error!(asset_uuid = %asset.uuid, error = %e, "Mismatch not recorded");
                }
            }
        }
        return Err(SshKeyTestRefusal::Failed(e));
    }
    Ok(())
}

/// Open the route of a SQL asset as a connection would, sign in, close.
/// vauban-access decides again that the caller manages assets, and signs
/// the token for the stored destination.
pub async fn sql_route(state: &AppState, user_uuid: &str, asset_uuid: &str) -> Result<(), String> {
    let Some(proxy) = state.proxy_db.as_ref().filter(|p| p.is_ready()) else {
        return Err("probe_proxy_unavailable".to_string());
    };
    let resolution = match state
        .access_client
        .issue_db_probe(user_uuid, asset_uuid)
        .await
    {
        Ok(Some(resolution)) => resolution,
        Ok(None) => return Err("route_refused".to_string()),
        Err(e) => {
            tracing::warn!(asset_uuid, error = %e, "SQL route test: no authorization");
            return Err("probe_unavailable".to_string());
        }
    };
    match proxy.probe(resolution).await {
        Ok(None) => {
            tracing::info!(asset_uuid, user_uuid, "SQL route test succeeded");
            Ok(())
        }
        Ok(Some(code)) => {
            let code = shown_code(&code).to_string();
            tracing::info!(asset_uuid, user_uuid, code, "SQL route test failed");
            Err(code)
        }
        Err(e) => {
            tracing::warn!(asset_uuid, error = %e, "SQL route test: no outcome");
            Err("probe_timeout".to_string())
        }
    }
}

/// Compare the certificate the RDP target presents with the pinned one.
async fn rdp_certificate(
    state: &AppState,
    proxy: &crate::ipc::ProxyRdpClient,
    asset: &Asset,
    user_uuid: &str,
    caller_has_assets_manage: bool,
) -> Result<(), &'static str> {
    let flag = TrustAnchorFlag::RdpServerCertMismatch;
    let pinned = flag
        .pin_in(&asset.connection_config)
        .filter(|p| !p.trim().is_empty())
        .ok_or(CODE_NO_PIN)?;
    let asset_uuid = asset.uuid.to_string();
    let identity = crate::ipc::CertFetchIdentity {
        access_client: state.access_client.as_ref(),
        user_uuid,
        asset_uuid: &asset_uuid,
        caller_has_assets_manage,
        probe: false,
    };
    match proxy
        .fetch_server_cert(
            &asset.hostname,
            asset.port as u16,
            state.supervisor.as_deref(),
            Some(identity),
        )
        .await
    {
        Ok((presented, _)) if presented == pinned => Ok(()),
        Ok(_) => {
            match state.db_pool.get().await {
                Ok(mut conn) => {
                    crate::handlers::web::flag_rdp_cert_mismatch(
                        &mut conn,
                        asset.uuid,
                        &asset.connection_config,
                    )
                    .await;
                }
                Err(e) => {
                    tracing::error!(asset_uuid = %asset.uuid, error = %e, "Mismatch not recorded");
                }
            }
            Err(RdpOpenFailure::ServerCertificateMismatch.as_str())
        }
        Err(e) => {
            tracing::info!(asset_uuid = %asset.uuid, error = %e, "RDP certificate test failed");
            Err(CODE_UNREACHABLE)
        }
    }
}

/// What a test found.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Outcome {
    pub success: bool,
    /// What was checked: `ssh_key`, `sql_sign_in`, `rdp_certificate`, or
    /// `none`. An RDP asset whose certificate matches has not signed in.
    pub check: &'static str,
    pub code: String,
    pub message: &'static str,
}

impl Outcome {
    fn new(check: &'static str, result: Result<(), (String, &'static str)>) -> Self {
        match result {
            Ok(()) => Self {
                success: true,
                check,
                code: CODE_OK.to_string(),
                message: "The test succeeded.",
            },
            Err((code, message)) => Self {
                success: false,
                check,
                code,
                message,
            },
        }
    }

    fn unsupported() -> Self {
        Self {
            success: false,
            check: "none",
            code: CODE_UNSUPPORTED.to_string(),
            message: "No connection test exists for this asset as it is configured.",
        }
    }
}

const NO_PIN_MESSAGE: &str =
    "No identity is pinned for this target: pin it before testing the connection.";

/// Test the connection of `asset`.
///
/// `Ok(None)`: the service that would run the test is not there, and
/// nothing was tried.
pub async fn run(
    state: &AppState,
    asset: &Asset,
    user_uuid: &str,
    caller_has_assets_manage: bool,
) -> Option<Outcome> {
    match asset.asset_type {
        AssetType::Ssh => {
            let text = |key: &str| {
                asset
                    .connection_config
                    .get(key)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            };
            if text("password") && !text("private_key") {
                return Some(Outcome::unsupported());
            }
            let proxy = state.ssh_proxy.as_ref()?;
            let tested = ssh_key(state, proxy, asset, user_uuid, caller_has_assets_manage).await;
            use crate::services::ssh_open_failure::{of_error, operation_message};
            Some(Outcome::new(
                "ssh_key",
                tested.map_err(|refusal| match refusal {
                    SshKeyTestRefusal::NoPrivateKey => (
                        CODE_NO_CREDENTIALS.to_string(),
                        "This asset has no stored credential to test.",
                    ),
                    SshKeyTestRefusal::NoPinnedHostKey => (CODE_NO_PIN.to_string(), NO_PIN_MESSAGE),
                    SshKeyTestRefusal::Failed(e) => (
                        of_error(&e)
                            .map_or(CODE_UNREACHABLE, |failure| failure.as_str())
                            .to_string(),
                        operation_message(&e),
                    ),
                }),
            ))
        }
        AssetType::Mysql | AssetType::Postgres => {
            let tested = sql_route(state, user_uuid, &asset.uuid.to_string()).await;
            if tested.as_ref().is_err_and(|c| {
                matches!(c.as_str(), "probe_proxy_unavailable" | "probe_unavailable")
            }) {
                return None;
            }
            Some(Outcome::new(
                "sql_sign_in",
                tested.map_err(|code| {
                    let sentence = route_test_sentence(&code);
                    (code, sentence)
                }),
            ))
        }
        AssetType::Rdp => {
            let proxy = state.rdp_proxy.as_ref()?;
            let tested =
                rdp_certificate(state, proxy, asset, user_uuid, caller_has_assets_manage).await;
            Some(Outcome::new(
                "rdp_certificate",
                tested.map_err(|code| {
                    let message = match code {
                        CODE_NO_PIN => NO_PIN_MESSAGE,
                        CODE_UNREACHABLE => crate::services::rdp_open_failure::UNREACHABLE_MESSAGE,
                        _ => crate::services::rdp_open_failure::message(
                            RdpOpenFailure::ServerCertificateMismatch,
                        ),
                    };
                    (code.to_string(), message)
                }),
            ))
        }
        AssetType::Mcp
        | AssetType::IacsModbus
        | AssetType::IacsOpcua
        | AssetType::IacsProfinet
        | AssetType::IacsIec104
        | AssetType::IacsEnip
        | AssetType::IacsBacnetSc
        | AssetType::IacsDnp3
        | AssetType::IacsIec61850
        | AssetType::IacsTcp => Some(Outcome::unsupported()),
    }
}

/// Count one more request of this key to a target. `Some(seconds)`: the
/// limit is reached, and this is when to come back.
pub async fn key_must_wait(state: &AppState, caller: ApiCaller) -> AppResult<Option<u64>> {
    let Some(key) = caller.key_uuid else {
        return Ok(None);
    };
    must_wait(
        state,
        format!("target-contact:key:{key}"),
        CONTACTS_PER_KEY_PER_MINUTE,
    )
    .await
}

/// The same for one asset. Counted once the asset is known to be within
/// reach, so that a key cannot fill the table with invented UUIDs.
pub async fn asset_must_wait(state: &AppState, asset_uuid: Uuid) -> AppResult<Option<u64>> {
    must_wait(
        state,
        format!("connection-test:asset:{asset_uuid}"),
        TESTS_PER_ASSET_PER_MINUTE,
    )
    .await
}

async fn must_wait(state: &AppState, key: String, limit: u32) -> AppResult<Option<u64>> {
    let checked = state.rate_limiter.check(&key, limit).await?;
    Ok((!checked.allowed).then(|| checked.reset_in_secs.max(1)))
}

/// 429 with the time to wait.
pub fn wait_response(seconds: u64) -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        [(axum::http::header::RETRY_AFTER, seconds.to_string())],
        AppError::TooManyRequests("Too many requests to targets: retry later".to_string()),
    )
        .into_response()
}

/// The details of a line about an API request on a target.
#[must_use]
pub fn details(
    caller: ApiCaller,
    asset_uuid: Uuid,
    outcome: serde_json::Value,
) -> serde_json::Value {
    let mut details = serde_json::json!({
        "asset": asset_uuid,
        "via": "api",
        "api_key_id": caller.key_uuid,
    });
    if let (Some(details), serde_json::Value::Object(outcome)) = (details.as_object_mut(), outcome)
    {
        details.extend(outcome);
    }
    details
}

/// Write the outcome of an API request about a target to the audit log.
pub fn audit(
    state: &AppState,
    event_type: AuditEventType,
    user_uuid: &str,
    caller: ApiCaller,
    asset_uuid: Uuid,
    outcome: serde_json::Value,
) {
    let details = details(caller, asset_uuid, outcome);
    crate::services::emit_audit(
        state,
        crate::ipc::AuditEvent::new(event_type, details.to_string()).user(user_uuid.to_string()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_from_a_proxy_is_shown_only_if_it_is_one() {
        assert_eq!(shown_code("tls_pin_mismatch"), "tls_pin_mismatch");
        for text in ["", "Access denied", "<b>", "a\nb", &"x".repeat(49)] {
            assert_eq!(shown_code(text), "unknown");
        }
    }

    #[test]
    fn an_outcome_has_the_same_four_fields_in_every_case() {
        for outcome in [
            Outcome::new("ssh_key", Ok(())),
            Outcome::new("ssh_key", Err(("host_key_mismatch".to_string(), "x"))),
            Outcome::unsupported(),
        ] {
            let json = serde_json::to_value(&outcome).expect("json");
            let mut keys: Vec<&String> = json.as_object().expect("object").keys().collect();
            keys.sort_unstable();
            assert_eq!(keys, ["check", "code", "message", "success"]);
            assert_eq!(outcome.success, outcome.code == CODE_OK);
        }
    }

    /// The time to wait is said in whole seconds and is never zero.
    #[test]
    fn the_wait_is_a_429_with_retry_after() {
        let response = wait_response(7);
        assert_eq!(response.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["retry-after"], "7");
    }
}
