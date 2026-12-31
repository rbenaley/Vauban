//! End-to-end tests of an administrator's discovery (MCP Arch §13.5): the
//! real `handle_mcp_discover` talks to `test_upstream::FakeUpstream` over
//! pinned TLS.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::discover_list::DiscoverIdentity;
use crate::mcp_fix_e2e_tests::{
    DISCOVER_ASSET, discover_as, discover_state, test_identity_public_key,
    wire_reconnecting_rebroker,
};
use crate::test_upstream::{FakeUpstream, Mode};
use shared::mcp_policy::{
    DISCOVER_LIST_TOO_LARGE, DISCOVER_TEXT_TOO_LARGE, DISCOVER_TOO_SLOW, DISCOVER_UNKNOWN_VERSION,
};

/// The tools a discovery found, or the sentence it failed with.
async fn discovered(
    state: &GatewayState,
    up: &FakeUpstream,
    who: Option<DiscoverIdentity>,
) -> Result<Vec<String>, String> {
    let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let _served = wire_reconnecting_rebroker(state, Arc::clone(&pending), up);
    let Message::McpDiscovered {
        success,
        tools_json,
        error,
        ..
    } = discover_as(state, pending, up, Some(up.spki_pin.clone()), who).await
    else {
        panic!("expected McpDiscovered");
    };
    assert_eq!(success, tools_json.is_some());
    match tools_json {
        Some(json) => Ok(
            serde_json::from_str::<Value>(&json).unwrap()["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_string())
                .collect(),
        ),
        None => Err(error.unwrap()),
    }
}

/// A server that gives its list one tool at a time: the discovery holds
/// them all.
#[tokio::test]
async fn e2e_a_discovery_reads_every_page_of_the_list() {
    let up = FakeUpstream::start(Mode {
        page_size: Some(1),
        filler_tools: 3,
        ..Mode::default()
    })
    .await;
    let tools = discovered(&discover_state(), &up, None).await.unwrap();
    assert_eq!(tools.len(), 5, "{tools:?}");
    for name in ["echo", "delete_task"] {
        assert!(tools.iter().any(|t| t == name), "{name} in {tools:?}");
    }
    let pages = up
        .received()
        .iter()
        .filter(|r| r.body["method"] == "tools/list")
        .count();
    assert_eq!(pages, 5);
}

/// A list that never ends is refused whole and in time: what was read so
/// far is not given as if it were all.
#[tokio::test]
async fn attack_an_endless_list_is_refused_whole() {
    let up = FakeUpstream::start(Mode {
        endless_pages: true,
        ..Mode::default()
    })
    .await;
    let refused = discovered(&discover_state(), &up, None).await;
    assert_eq!(refused.unwrap_err(), DISCOVER_LIST_TOO_LARGE);
    let asked = up.received().len();
    assert!(
        asked <= crate::server_compare::MAX_COMPARE_PAGES + 2,
        "{asked}"
    );
}

/// Every request of a discovery on a forwarding asset carries the
/// administrator's name, signed with the asset's key; without the setting
/// nothing is said.
#[tokio::test]
async fn e2e_a_discovery_is_signed_for_its_administrator() {
    let up = FakeUpstream::start(Mode::default()).await;
    let who = DiscoverIdentity {
        user_name: "alice".into(),
        public_key: crate::mcp_fix_e2e_tests::test_identity_public_key(),
        key_blob: crate::mcp_fix_e2e_tests::sealed_seed(DISCOVER_ASSET),
    };
    discovered(&discover_state(), &up, Some(who)).await.unwrap();
    let signed = up.received();
    assert_eq!(signed.len(), 3, "initialize, initialized, tools/list");
    for r in &signed {
        let token = r
            .headers
            .get("x-vauban-identity")
            .unwrap_or_else(|| panic!("unsigned: {}", r.body));
        let claims = crate::identity_jwt::verify(
            token,
            &test_identity_public_key(),
            DISCOVER_ASSET,
            unix_now() as u64,
        )
        .expect("verifies with the asset's public key");
        assert_eq!(
            (claims.sub.as_str(), claims.name.as_str()),
            ("user-d", "alice")
        );
    }
    discovered(&discover_state(), &up, None).await.unwrap();
    for r in &up.received()[3..] {
        assert!(!r.headers.keys().any(|k| k.starts_with("x-vauban-")));
    }
}

/// Another asset's signing key signs nothing, though the vault opens it: the
/// server is not asked.
#[tokio::test]
async fn attack_a_discovery_never_signs_with_the_key_of_another_asset() {
    let up = FakeUpstream::start(Mode::default()).await;
    let who = DiscoverIdentity {
        user_name: "alice".into(),
        public_key: crate::mcp_fix_e2e_tests::test_identity_public_key(),
        key_blob: crate::mcp_fix_e2e_tests::sealed_seed(crate::mcp_fix_e2e_tests::OPEN_ASSET),
    };
    let refused = discovered(&discover_state(), &up, Some(who)).await;
    assert!(refused.unwrap_err().starts_with(DISCOVER_NOT_SIGNED));
    assert!(up.received().is_empty());
}

/// The asset's own key opens to something that signs nothing: the server is not asked
/// without the administrator's name.
#[tokio::test]
async fn attack_a_discovery_that_cannot_be_signed_is_not_made() {
    let up = FakeUpstream::start(Mode::default()).await;
    let state = discover_state();
    let who = DiscoverIdentity {
        user_name: "alice".into(),
        public_key: crate::mcp_fix_e2e_tests::test_identity_public_key(),
        key_blob: crate::test_support::sealed(
            crate::vault::SecretKind::IdentityKey,
            DISCOVER_ASSET,
            "not a signing key",
        ),
    };
    let vault = crate::test_support::credentials_vault();
    let refused = crate::mcp_fix_e2e_tests::discover_with_vault(&state, &up, who, vault).await;
    let Message::McpDiscovered {
        success: false,
        error: Some(why),
        ..
    } = refused
    else {
        panic!("not refused: {refused:?}");
    };
    assert!(why.starts_with(DISCOVER_NOT_SIGNED), "{why}");
    assert!(up.received().is_empty());
}

/// A signing key that is missing or in clear is refused before the vault is
/// asked: nothing is signed, the server is not asked, and the sentence never
/// holds the key.
#[tokio::test]
async fn attack_a_discovery_with_a_missing_or_clear_signing_key_is_not_made() {
    let up = FakeUpstream::start(Mode::default()).await;
    let state = discover_state();
    for (key_blob, why) in [
        (Vec::new(), "no signing key arrived for this visit"),
        (
            b"seed-in-clear".to_vec(),
            "the signing key is not vault ciphertext (refused)",
        ),
    ] {
        let who = DiscoverIdentity {
            user_name: "alice".into(),
            public_key: crate::mcp_fix_e2e_tests::test_identity_public_key(),
            key_blob,
        };
        let refused = discovered(&state, &up, Some(who)).await.unwrap_err();
        assert_eq!(refused, format!("{DISCOVER_NOT_SIGNED}: {why}"));
    }
    assert!(up.received().is_empty());
}

/// The identity of this discovery was dropped, too many being waiting: the
/// server is not asked without the administrator's name.
#[tokio::test]
async fn attack_a_discovery_whose_identity_was_dropped_is_not_made_unsigned() {
    let up = FakeUpstream::start(Mode::default()).await;
    let state = discover_state();
    let now = crate::unix_now();
    for i in 0..=crate::MAX_PENDING_PARTS_VISITS {
        let who = DiscoverIdentity {
            user_name: "alice".into(),
            public_key: crate::mcp_fix_e2e_tests::test_identity_public_key(),
            key_blob: Vec::new(),
        };
        state.keep_discover_identity(format!("d{i}"), who, now);
    }
    let why = discovered(&state, &up, None).await.unwrap_err();
    assert!(why.starts_with(DISCOVER_NOT_SIGNED), "{why}");
    assert!(up.received().is_empty());
}

/// Identities whose discovery never comes: no more than the bound are
/// kept, one already waiting is replaced, and old ones leave.
#[tokio::test]
async fn limit_identities_waiting_for_a_discovery_are_bounded_and_expire() {
    let state = discover_state();
    let who = |name: &str| DiscoverIdentity {
        user_name: name.into(),
        public_key: crate::mcp_fix_e2e_tests::test_identity_public_key(),
        key_blob: Vec::new(),
    };
    for i in 0..crate::MAX_PENDING_PARTS_VISITS {
        state.keep_discover_identity(format!("d{i}"), who("first"), 1000.0);
    }
    state.keep_discover_identity("over".into(), who("first"), 1000.0);
    // Dropped: that discovery is refused, not made without its name.
    let dropped = state.take_discover_identity("over", 1000.0);
    assert!(dropped.is_err_and(|why| why.contains("try again")));
    state.keep_discover_identity("d0".into(), who("second"), 1000.0);
    assert_eq!(
        state
            .take_discover_identity("d0", 1000.0)
            .unwrap()
            .unwrap()
            .user_name,
        "second"
    );
    let later = 1000.0 + crate::PARTS_KEEP_SECS + 1.0;
    state.keep_discover_identity("new".into(), who("first"), later);
    let take = |sid: &str| state.take_discover_identity(sid, later).unwrap();
    assert!(take("d1").is_none(), "expired");
    assert!(take("new").is_some());
    assert!(take("new").is_none(), "taken once");
}

/// A server that answers `initialize` and then keeps the list to itself:
/// the discovery answers at its own limit, before web gives up, and says
/// why.
#[tokio::test]
async fn limit_a_discovery_answers_before_the_page_gives_up() {
    assert!(
        discover_list::DISCOVER_DEADLINE.as_secs() < shared::mcp_policy::DISCOVER_LIMIT_SECS,
        "the reason reaches web first"
    );
    let up = FakeUpstream::start(Mode {
        list_delay: Some(Duration::from_secs(60)),
        ..Mode::default()
    })
    .await;
    let mut state = discover_state();
    assert_eq!(state.discover_deadline, discover_list::DISCOVER_DEADLINE);
    state.discover_deadline = Duration::from_millis(300);
    let answer = tokio::time::timeout(Duration::from_secs(10), discovered(&state, &up, None))
        .await
        .expect("answers at its limit");
    assert_eq!(answer.unwrap_err(), DISCOVER_TOO_SLOW);
}

/// A server that speaks another version of the protocol: its list is not
/// read, and the sentence says which versions Vauban speaks.
#[tokio::test]
async fn e2e_a_discovery_of_an_unknown_version_says_so() {
    for answer in [
        json!({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2099-01-01"}}),
        json!({"jsonrpc": "2.0", "id": 1, "error": {
            "code": -32602, "message": "Unsupported protocol version",
            "data": {"supported": ["2099-01-01"]}
        }}),
    ] {
        let up = FakeUpstream::start(Mode {
            raw_replies: HashMap::from([("initialize".to_string(), answer)]),
            ..Mode::default()
        })
        .await;
        let refused = discovered(&discover_state(), &up, None).await;
        assert_eq!(refused.unwrap_err(), DISCOVER_UNKNOWN_VERSION);
        assert_eq!(up.received().len(), 1, "the list is not asked for");
    }
}

/// A message that asks for no discovery is no discovery: nothing is opened
/// and nothing is answered to web.
#[tokio::test]
async fn attack_a_message_that_is_no_discovery_opens_nothing() {
    let state = discover_state();
    let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let ping = || Message::Control(shared::messages::ControlMessage::Ping { seq: 1 });
    let asked = handle_mcp_discover(&state, Some(Arc::clone(&pending)), None, ping()).await;
    assert!(asked.is_none(), "{asked:?}");
    let read = discover_catalogue(&state, Some(Arc::clone(&pending)), None, ping()).await;
    assert!(read.is_none(), "{read:?}");
    assert!(pending.lock().await.is_empty());
}

/// The list fits and the server's instructions do not fit with it, once
/// escaped: the administrator reads why, instead of a server said to be slow.
#[tokio::test]
async fn limit_a_discovery_with_huge_instructions_says_so() {
    let up = FakeUpstream::start(Mode {
        // Two bytes each once written in JSON, four in the JSON in JSON.
        instructions: Some("\"".repeat(shared::ipc::MAX_MESSAGE_SIZE / 2)),
        ..Mode::default()
    })
    .await;
    let refused = discovered(&discover_state(), &up, None).await;
    assert_eq!(refused.unwrap_err(), DISCOVER_TEXT_TOO_LARGE);
}

/// Attack: a server answers its list with an error of a megabyte. What web
/// gets of it is short, and the message leaves.
#[tokio::test]
async fn attack_a_huge_error_of_the_server_is_cut() {
    let mut mode = Mode::default();
    mode.raw_replies.insert(
        "tools/list".into(),
        json!({"jsonrpc": "2.0", "id": 2, "error": {"code": 1, "message": "é".repeat(400_000)}}),
    );
    let up = FakeUpstream::start(mode).await;
    let refused = discovered(&discover_state(), &up, None).await.unwrap_err();
    assert!(refused.contains("é"), "the server's error, not another");
    assert!(refused.chars().count() <= 1025, "{}", refused.len());
}

/// SECURITY: a discovery is not signed either when the public key of the
/// asset page is not the one of its seed.
#[tokio::test]
async fn attack_a_discovery_with_a_replaced_public_key_is_not_made() {
    let up = FakeUpstream::start(Mode::default()).await;
    let who = DiscoverIdentity {
        user_name: "alice".into(),
        public_key: "somebody-elses".into(),
        key_blob: crate::mcp_fix_e2e_tests::sealed_seed(DISCOVER_ASSET),
    };
    let refused = discovered(&discover_state(), &up, Some(who)).await;
    let said = refused.unwrap_err();
    assert_eq!(
        said,
        format!(
            "{DISCOVER_NOT_SIGNED}: {}",
            crate::vault::PUBLIC_KEY_REPLACED
        )
    );
    assert!(up.received().is_empty());
}
