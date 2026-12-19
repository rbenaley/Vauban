//! The proxy gate for an asset reached through a route
//! (`proxy_gate::verify_routed_proxy`). One test only: the key and the
//! replay cache are process-wide.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use shared::messages::Service;
use shared::session_token::{
    SESSION_TOKEN_VERIFYING_KEY_ENV, SessionToken, SessionTokenParams, TokenIssuerKey, TokenRoute,
    proxy_gate,
};
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn route(gateway: &str, revision: u32) -> TokenRoute {
    TokenRoute {
        gateway_asset_uuid: gateway.into(),
        route_revision: revision,
    }
}

fn mint(key: &TokenIssuerKey, sid: &str, route: TokenRoute) -> Vec<u8> {
    SessionToken::mint_routed(
        key,
        now(),
        SessionTokenParams {
            session_id: sid.into(),
            user_uuid: "user-1".into(),
            asset_uuid: "asset-sql".into(),
            protocol: "postgres".into(),
            host: "gw.contoso.com".into(),
            port: 22,
            target_service: Service::ProxyDb,
        },
        None,
        route,
    )
    .unwrap()
    .to_bytes()
    .unwrap()
}

fn routed(token: &[u8], sid: &str, route: TokenRoute) -> bool {
    proxy_gate::verify_routed_proxy(token, "user-1", "asset-sql", "postgres", sid, route)
}

#[test]
fn routed_proxy_gate_binds_the_gateway_and_the_revision() {
    let key = TokenIssuerKey::generate().unwrap();
    // SAFETY: single-threaded here; no other thread exists yet in
    // this test binary.
    unsafe {
        std::env::set_var(
            SESSION_TOKEN_VERIFYING_KEY_ENV,
            key.verifying_key().to_base64(),
        )
    };
    proxy_gate::init_from_env().unwrap();

    // The route the token was signed for: accepted, once.
    let token = mint(&key, "s-1", route("gw-1", 7));
    assert!(routed(&token, "s-1", route("gw-1", 7)));
    assert!(
        !routed(&token, "s-1", route("gw-1", 7)),
        "a routed token opens one connection"
    );

    // Signed before the route changed.
    let token = mint(&key, "s-2", route("gw-1", 7));
    assert!(!routed(&token, "s-2", route("gw-1", 8)));
    // Signed for another gateway, or for none.
    let token = mint(&key, "s-3", route("gw-1", 7));
    assert!(!routed(&token, "s-3", route("gw-2", 7)));
    let token = mint(&key, "s-4", route("", 7));
    assert!(!routed(&token, "s-4", route("gw-1", 7)));
    // A refusal on the route does not consume the token.
    assert!(routed(&token, "s-4", route("", 7)));

    // A direct route with a revision is a route: the plain proxy role
    // refuses it, the routed role accepts it.
    let token = mint(&key, "s-5", route("", 3));
    assert!(!proxy_gate::verify_proxy(
        &token,
        "user-1",
        "asset-sql",
        "postgres",
        "s-5"
    ));
    assert!(routed(&token, "s-5", route("", 3)));

    // The other fields are still bound.
    let token = mint(&key, "s-6", route("gw-1", 7));
    assert!(!routed(&token, "s-other", route("gw-1", 7)));
    assert!(!proxy_gate::verify_routed_proxy(
        &token,
        "user-2",
        "asset-sql",
        "postgres",
        "s-6",
        route("gw-1", 7)
    ));
    assert!(!proxy_gate::verify_routed_proxy(
        &token,
        "user-1",
        "asset-sql",
        "mysql",
        "s-6",
        route("gw-1", 7)
    ));
    assert!(!routed(&[], "s-6", route("gw-1", 7)));
    assert!(routed(&token, "s-6", route("gw-1", 7)));

    // A token of another issuer.
    let other = TokenIssuerKey::generate().unwrap();
    let token = mint(&other, "s-7", route("gw-1", 7));
    assert!(!routed(&token, "s-7", route("gw-1", 7)));
}
