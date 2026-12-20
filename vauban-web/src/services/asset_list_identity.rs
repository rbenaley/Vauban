//! Shared identity of an asset row on `/assets` and `/assets/manage`.
//!
//! Both lists show the same badges (IACS, SQL engine, RDP authentication
//! mode) and the same endpoint line. A SQL asset reached through an SSH
//! gateway is displayed as `{hostname}:{port} running on {gateway}` so a
//! loopback destination is not read as the bastion itself.
//!
//! Handlers fill [`AssetListIdentity`] through [`identity_for`]; the
//! Askama partial `assets/_list_identity.html` is the only markup that
//! renders it.

use std::collections::HashMap;

use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::db_mandate::Engine;
use shared::messages::DbRouteMode;

use crate::models::asset::AssetType;
use crate::schema::assets;

/// Badges and endpoint line shared by the user-zone and admin-zone lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssetListIdentity {
    pub is_iacs: bool,
    pub iacs_protocol_label: String,
    pub is_sql: bool,
    /// `MySQL / MariaDB` or `PostgreSQL`; empty for other rows.
    pub sql_engine_label: &'static str,
    /// `NTLM`, `Kerberos`, `Kerberos RA`, `Kerberos RCG`; empty otherwise.
    pub rdp_auth_label: String,
    pub rdp_uses_kerberos: bool,
    /// `{hostname}:{port}`, plus ` running on {gateway}` when the SQL
    /// route uses an SSH gateway whose hostname is known.
    pub endpoint_label: String,
}

impl AssetListIdentity {
    /// Identity of a plain row, for template tests.
    pub fn plain(hostname: &str, port: i32) -> Self {
        Self {
            endpoint_label: format!("{hostname}:{port}"),
            ..Self::default()
        }
    }
}

/// Compact SQL engine label for list badges. Same wording as the
/// mandate UI (`handlers::web::db_mandate::engine_label`).
pub const fn sql_engine_label(engine: Engine) -> &'static str {
    match engine {
        Engine::Mysql => "MySQL / MariaDB",
        Engine::Postgres => "PostgreSQL",
    }
}

/// Endpoint line of a list row.
///
/// Direct routes and non-SQL assets stay `{hostname}:{port}`. A gateway
/// route appends ` running on {gateway}` when the gateway hostname is
/// known; a missing gateway leaves the destination alone.
pub fn endpoint_label(hostname: &str, port: i32, gateway_hostname: Option<&str>) -> String {
    match gateway_hostname.map(str::trim).filter(|h| !h.is_empty()) {
        Some(gateway) => format!("{hostname}:{port} running on {gateway}"),
        None => format!("{hostname}:{port}"),
    }
}

/// Whether this stored route mode sends the destination through a gateway.
pub fn route_uses_gateway(db_route_mode: Option<&str>) -> bool {
    db_route_mode
        .and_then(DbRouteMode::parse)
        .is_some_and(DbRouteMode::uses_gateway)
}

/// Build the shared identity of one asset row.
pub fn identity_for(
    asset_type: AssetType,
    hostname: &str,
    port: i32,
    connection_config: &serde_json::Value,
    db_route_mode: Option<&str>,
    gateway_hostname: Option<&str>,
) -> AssetListIdentity {
    let rdp_auth_mode = (asset_type == AssetType::Rdp)
        .then(|| crate::services::rdp_auth_mode::stored_mode(connection_config));
    let gateway = route_uses_gateway(db_route_mode)
        .then_some(gateway_hostname)
        .flatten();
    AssetListIdentity {
        is_iacs: asset_type.is_iacs(),
        iacs_protocol_label: asset_type
            .iacs_protocol()
            .map(|p| p.as_str().to_string())
            .unwrap_or_default(),
        is_sql: asset_type.is_sql(),
        sql_engine_label: asset_type.sql_engine().map(sql_engine_label).unwrap_or(""),
        rdp_auth_label: rdp_auth_mode
            .map(crate::services::rdp_auth_mode::badge_label)
            .unwrap_or_default()
            .to_string(),
        rdp_uses_kerberos: rdp_auth_mode.is_some_and(|m| m.uses_kerberos()),
        endpoint_label: endpoint_label(hostname, port, gateway),
    }
}

/// Hostnames of the SSH gateways named by a page of SQL assets.
///
/// One query for the page. A missing or deleted row is omitted: the
/// list then shows the destination without a `running on` suffix.
pub async fn load_gateway_hostnames(
    conn: &mut diesel_async::AsyncPgConnection,
    gateway_ids: &[i32],
) -> Result<HashMap<i32, String>, diesel::result::Error> {
    if gateway_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(i32, String)> = assets::table
        .filter(assets::id.eq_any(gateway_ids))
        .filter(assets::is_deleted.eq(false))
        .select((assets::id, assets::hostname))
        .load(conn)
        .await?;
    Ok(rows.into_iter().collect())
}

/// Gateway hostname for a row, when the route uses a gateway and the
/// page load found it.
pub fn gateway_hostname_for<'a>(
    db_route_mode: Option<&str>,
    gateway_id: Option<i32>,
    hostnames: &'a HashMap<i32, String>,
) -> Option<&'a str> {
    if !route_uses_gateway(db_route_mode) {
        return None;
    }
    gateway_id.and_then(|id| hostnames.get(&id).map(String::as_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn empty_config() -> serde_json::Value {
        json!({})
    }

    #[test]
    fn ssh_row_has_plain_endpoint_and_no_sql_or_rdp_badge() {
        let id = identity_for(
            AssetType::Ssh,
            "srv01.contoso.com",
            22,
            &empty_config(),
            None,
            None,
        );
        assert!(!id.is_sql);
        assert!(!id.is_iacs);
        assert!(id.sql_engine_label.is_empty());
        assert!(id.rdp_auth_label.is_empty());
        assert_eq!(id.endpoint_label, "srv01.contoso.com:22");
    }

    #[test]
    fn postgres_direct_route_shows_sql_badge_without_gateway_suffix() {
        let id = identity_for(
            AssetType::Postgres,
            "db01.contoso.com",
            5432,
            &empty_config(),
            Some("direct_tls"),
            Some("gw01.contoso.com"),
        );
        assert!(id.is_sql);
        assert_eq!(id.sql_engine_label, "PostgreSQL");
        assert_eq!(id.endpoint_label, "db01.contoso.com:5432");
    }

    #[test]
    fn mysql_loopback_route_appends_gateway_hostname() {
        let id = identity_for(
            AssetType::Mysql,
            "127.0.0.1",
            3306,
            &empty_config(),
            Some("ssh_loopback"),
            Some("gw01.contoso.com"),
        );
        assert_eq!(id.sql_engine_label, "MySQL / MariaDB");
        assert_eq!(
            id.endpoint_label,
            "127.0.0.1:3306 running on gw01.contoso.com"
        );
    }

    #[test]
    fn postgres_ssh_tls_route_appends_gateway_hostname() {
        let id = identity_for(
            AssetType::Postgres,
            "db01.contoso.com",
            5432,
            &empty_config(),
            Some("ssh_tls"),
            Some("gw01.contoso.com"),
        );
        assert_eq!(
            id.endpoint_label,
            "db01.contoso.com:5432 running on gw01.contoso.com"
        );
    }

    #[test]
    fn missing_gateway_leaves_destination_without_suffix() {
        let id = identity_for(
            AssetType::Postgres,
            "127.0.0.1",
            5432,
            &empty_config(),
            Some("ssh_loopback"),
            None,
        );
        assert_eq!(id.endpoint_label, "127.0.0.1:5432");
    }

    #[test]
    fn rdp_badges_cover_every_mode() {
        let cases = [
            (json!({}), "NTLM", false),
            (json!({"rdp_auth_mode": "ntlm"}), "NTLM", false),
            (json!({"rdp_auth_mode": "kerberos"}), "Kerberos", true),
            (
                json!({"rdp_auth_mode": "kerberos_restricted_admin"}),
                "Kerberos RA",
                true,
            ),
            (
                json!({"rdp_auth_mode": "kerberos_remote_guard"}),
                "Kerberos RCG",
                true,
            ),
        ];
        for (config, label, kerberos) in cases {
            let id = identity_for(
                AssetType::Rdp,
                "win01.contoso.com",
                3389,
                &config,
                None,
                None,
            );
            assert_eq!(id.rdp_auth_label, label, "{config}");
            assert_eq!(id.rdp_uses_kerberos, kerberos, "{config}");
            assert!(!id.is_sql);
        }
    }

    #[test]
    fn sql_engine_labels_match_mandate_wording() {
        assert_eq!(sql_engine_label(Engine::Mysql), "MySQL / MariaDB");
        assert_eq!(sql_engine_label(Engine::Postgres), "PostgreSQL");
    }

    #[test]
    fn gateway_hostname_for_ignores_direct_routes() {
        let mut map = HashMap::new();
        map.insert(7, "gw01.contoso.com".to_string());
        assert_eq!(
            gateway_hostname_for(Some("direct_tls"), Some(7), &map),
            None
        );
        assert_eq!(
            gateway_hostname_for(Some("ssh_loopback"), Some(7), &map),
            Some("gw01.contoso.com")
        );
        assert_eq!(gateway_hostname_for(Some("ssh_tls"), Some(8), &map), None);
    }

    proptest::proptest! {
        #[test]
        fn endpoint_without_gateway_is_host_colon_port(
            hostname in "[a-z0-9.-]{1,40}",
            port in 1i32..65535,
        ) {
            let label = endpoint_label(&hostname, port, None);
            proptest::prop_assert_eq!(label, format!("{}:{}", hostname, port));
        }

        #[test]
        fn endpoint_with_gateway_keeps_destination_and_suffix(
            hostname in "[a-z0-9.-]{1,40}",
            port in 1i32..65535,
            gateway in "[a-z0-9.-]{1,40}",
        ) {
            let label = endpoint_label(&hostname, port, Some(&gateway));
            let destination = format!("{}:{}", hostname, port);
            let suffix = format!("running on {}", gateway);
            proptest::prop_assert!(label.starts_with(&destination));
            proptest::prop_assert!(label.contains(&suffix));
        }
    }
}
