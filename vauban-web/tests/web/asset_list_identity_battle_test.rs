//! Concurrent renders of the user-zone and admin-zone asset lists
//! must keep the same badges and the same endpoint line.

use std::sync::{Arc, Barrier};
use std::thread;

use askama::Template;
use uuid::Uuid;
use vauban_web::services::asset_list_identity::AssetListIdentity;
use vauban_web::templates::assets::asset_list::{AssetListItem, AssetListTemplate};
use vauban_web::templates::assets::manage::{ManageAssetItem, ManageAssetListTemplate};
use vauban_web::templates::base::{UserContext, VaubanConfig};

fn user() -> UserContext {
    UserContext {
        uuid: "u1".to_string(),
        username: "alice".to_string(),
        display_name: "Alice".to_string(),
        is_superuser: false,
        is_staff: false,
    }
}

fn vauban() -> VaubanConfig {
    VaubanConfig {
        brand_name: "VAUBAN".to_string(),
        brand_logo: None,
        theme: "dark".to_string(),
        ..Default::default()
    }
}

fn sql_identity() -> AssetListIdentity {
    AssetListIdentity {
        is_sql: true,
        sql_engine_label: "PostgreSQL",
        endpoint_label: "127.0.0.1:5432 running on gw01.contoso.com".to_string(),
        ..AssetListIdentity::default()
    }
}

fn rdp_identity() -> AssetListIdentity {
    AssetListIdentity {
        rdp_auth_label: "Kerberos".to_string(),
        rdp_uses_kerberos: true,
        endpoint_label: "win01.contoso.com:3389".to_string(),
        ..AssetListIdentity::default()
    }
}

fn user_sql_item() -> AssetListItem {
    AssetListItem {
        id: 1,
        uuid: Uuid::nil(),
        name: "pg-loop".to_string(),
        hostname: "127.0.0.1".to_string(),
        port: 5432,
        asset_type: "postgres".to_string(),
        status: "online".to_string(),
        group_name: None,
        requires_request: false,
        require_mfa: false,
        is_iacs: false,
        iacs_protocol_label: String::new(),
        identity: sql_identity(),
        list_name_is_link: false,
        sftp: Default::default(),
        terminal_hidden: false,
        is_sql: true,
        sql: Default::default(),
        sql_engine_label: "PostgreSQL",
    }
}

fn manage_sql_item() -> ManageAssetItem {
    ManageAssetItem {
        uuid: Uuid::nil(),
        name: "pg-loop".to_string(),
        hostname: "127.0.0.1".to_string(),
        port: 5432,
        asset_type: "postgres".to_string(),
        is_iacs: false,
        iacs_protocol_label: String::new(),
        status: "online".to_string(),
        group_name: None,
        rdp_auth_label: String::new(),
        rdp_uses_kerberos: false,
        identity: sql_identity(),
        list_name_is_link: true,
    }
}

fn user_rdp_item() -> AssetListItem {
    let mut item = user_sql_item();
    item.name = "win-rdp".to_string();
    item.hostname = "win01.contoso.com".to_string();
    item.port = 3389;
    item.asset_type = "rdp".to_string();
    item.is_sql = false;
    item.sql_engine_label = "";
    item.identity = rdp_identity();
    item
}

fn manage_rdp_item() -> ManageAssetItem {
    let mut item = manage_sql_item();
    item.name = "win-rdp".to_string();
    item.hostname = "win01.contoso.com".to_string();
    item.port = 3389;
    item.asset_type = "rdp".to_string();
    item.rdp_auth_label = "Kerberos".to_string();
    item.rdp_uses_kerberos = true;
    item.identity = rdp_identity();
    item
}

fn render_user(items: Vec<AssetListItem>) -> String {
    AssetListTemplate {
        title: "Assets".to_string(),
        user: Some(user()),
        vauban: vauban(),
        messages: Vec::new(),
        language_code: "en".to_string(),
        sidebar_content: None,
        header_user: None,
        assets: items,
        pagination: None,
        search: None,
        type_filter: None,
        status_filter: None,
        asset_types: vec![],
        statuses: vec![],
        require_justification: false,
        iacs_request_allowed: false,
        iacs_connect_allowed: false,
        user_has_active_ews: false,
    }
    .render()
    .expect("user list renders")
}

fn render_manage(items: Vec<ManageAssetItem>) -> String {
    ManageAssetListTemplate {
        title: "Manage Assets".to_string(),
        user: Some(user()),
        vauban: vauban(),
        messages: Vec::new(),
        language_code: "en".to_string(),
        sidebar_content: None,
        header_user: None,
        assets: items,
        pagination: None,
        search: None,
        type_filter: None,
        status_filter: None,
        asset_types: vec![],
        statuses: vec![],
    }
    .render()
    .expect("manage list renders")
}

fn assert_shared_identity(html: &str) {
    assert!(html.contains("SQL &middot; PostgreSQL"));
    assert!(html.contains("127.0.0.1:5432 running on gw01.contoso.com"));
    assert!(html.contains("data-rdp-auth-mode-badge"));
    assert!(html.contains("Kerberos"));
    assert!(html.contains("win01.contoso.com:3389"));
}

#[test]
fn battle_both_lists_keep_shared_identity_under_contention() {
    let expected_user = render_user(vec![user_sql_item(), user_rdp_item()]);
    let expected_manage = render_manage(vec![manage_sql_item(), manage_rdp_item()]);
    assert_shared_identity(&expected_user);
    assert_shared_identity(&expected_manage);
    assert!(!expected_user.contains("/assets/manage/"));
    assert!(expected_manage.contains("/assets/manage/"));

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let barrier = Arc::clone(&barrier);
        let expected_user = expected_user.clone();
        let expected_manage = expected_manage.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..16 {
                let user_html = render_user(vec![user_sql_item(), user_rdp_item()]);
                let manage_html = render_manage(vec![manage_sql_item(), manage_rdp_item()]);
                assert_eq!(user_html, expected_user);
                assert_eq!(manage_html, expected_manage);
                assert_shared_identity(&user_html);
                assert_shared_identity(&manage_html);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("battle thread");
    }
}
