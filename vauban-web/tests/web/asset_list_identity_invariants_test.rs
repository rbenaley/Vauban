//! Source pins: `/assets` and `/assets/manage` share one identity
//! partial and one Rust helper, so SQL / RDP badges and the gateway
//! endpoint cannot drift apart again.

const USER_LIST: &str = include_str!("../../templates/assets/asset_list.html");
const MANAGE_LIST: &str = include_str!("../../templates/assets/manage/list.html");
const PARTIAL: &str = include_str!("../../templates/assets/_list_identity.html");
const USER_HANDLER: &str = include_str!("../../src/handlers/web/assets.rs");
const MANAGE_HANDLER: &str = include_str!("../../src/handlers/web/manage_assets.rs");
const HELPER: &str = include_str!("../../src/services/asset_list_identity.rs");

#[test]
fn both_lists_include_the_shared_identity_partial() {
    let include = "{% include \"assets/_list_identity.html\" %}";
    assert!(
        USER_LIST.contains(include),
        "user-zone list must include the shared identity partial"
    );
    assert!(
        MANAGE_LIST.contains(include),
        "admin list must include the shared identity partial"
    );
}

#[test]
fn both_list_handlers_call_the_shared_identity_helper() {
    assert!(
        USER_HANDLER.contains("asset_list_identity::"),
        "user-zone list handler must fill rows through asset_list_identity"
    );
    assert!(
        MANAGE_HANDLER.contains("asset_list_identity::"),
        "admin list handler must fill rows through asset_list_identity"
    );
    assert!(
        MANAGE_HANDLER.contains("identity.endpoint_label"),
        "admin detail must reuse the shared endpoint label"
    );
}

#[test]
fn partial_carries_sql_rdp_and_gateway_endpoint_markup() {
    assert!(PARTIAL.contains("SQL &middot;"));
    assert!(PARTIAL.contains("data-rdp-auth-mode-badge"));
    assert!(PARTIAL.contains("running on"));
    assert!(PARTIAL.contains("asset.identity.endpoint_label"));
    assert!(HELPER.contains("running on"));
}

fn strip_askama_comments(source: &str) -> String {
    let mut out = String::new();
    let mut rest = source;
    while let Some(start) = rest.find("{#") {
        out.push_str(&rest[..start]);
        rest = &rest[start + 2..];
        match rest.find("#}") {
            Some(end) => rest = &rest[end + 2..],
            None => break,
        }
    }
    out.push_str(rest);
    out
}

#[test]
fn user_zone_list_source_does_not_advertise_manage_urls() {
    let markup = strip_askama_comments(USER_LIST);
    assert!(
        !markup.contains("/assets/manage/"),
        "user-zone list markup must not name the admin sub-tree"
    );
}

#[test]
fn admin_list_and_partial_have_no_session_opening_path() {
    let forbidden = [
        format!("connect{}rdp", "-"),
        format!("connect{}ssh", "_"),
        format!("submit{}access{}request", "_", "_"),
        "hx-post=\"/assets/".to_string(),
    ];
    for source in [MANAGE_LIST, PARTIAL] {
        for pat in &forbidden {
            assert!(
                !source.contains(pat.as_str()),
                "admin identity markup must never reference '{pat}'"
            );
        }
    }
}
