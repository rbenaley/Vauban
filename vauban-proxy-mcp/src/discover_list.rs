//! What an administrator's discovery asks the server beyond one post: the
//! whole tool list, page by page, and in the administrator's name when the
//! asset forwards identity.

use crate::server_compare::{MAX_COMPARE_PAGES, MAX_COMPARE_TOOLS, json_bytes};
use crate::upstream_http::{ForwardedIdentity, UpstreamError};
use crate::{GatewayState, identity_jwt, vault};
use serde_json::{Map, Value, json};
use shared::mcp_policy::DISCOVER_LIST_TOO_LARGE;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::time::Duration;
use tracing::warn;

/// A discovery answers within this, whatever the server does: web gives up
/// after `shared::mcp_policy::DISCOVER_LIMIT_SECS`, and the reason must
/// reach it first.
pub(crate) const DISCOVER_DEADLINE: Duration = Duration::from_secs(15);

/// Most bytes of tool cards a discovery hands to web: one IPC message
/// (`shared::ipc::MAX_MESSAGE_SIZE`), with room for the instructions, the
/// server card and the escaping of the JSON text.
pub(crate) const MAX_DISCOVER_BYTES: usize = shared::ipc::MAX_MESSAGE_SIZE - 32 * 1024;

/// Most bytes of everything a discovery hands to web, with room for the
/// envelope of the IPC message. Past it the message would not leave, and web
/// would say that the server is slow.
pub(crate) const MAX_DISCOVERED_BYTES: usize = shared::ipc::MAX_MESSAGE_SIZE - 1024;

/// Most characters kept of why a discovery failed: the server may have
/// written it.
const MAX_ERROR_CHARS: usize = 1024;

/// `error`, cut to what web shows.
pub(crate) fn bounded(error: String) -> String {
    match error.char_indices().nth(MAX_ERROR_CHARS) {
        Some((end, _)) => format!("{}…", &error[..end]),
        None => error,
    }
}

/// Fields of a tool that Vauban reads; the rest stays with the server.
const CARD_FIELDS: [&str; 6] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];

/// The list request for the page after `cursor`.
fn list_body(page: usize, cursor: Option<&Value>) -> Value {
    let params = cursor.map_or_else(|| json!({}), |c| json!({ "cursor": c }));
    json!({
        "jsonrpc": "2.0",
        "id": page + 2,
        "method": "tools/list",
        "params": params,
    })
}

/// Read every page of the server's list through `post`, and return one
/// `tools/list` answer that holds them all. A list that does not end, that
/// repeats a cursor or that is over the limits is refused whole: a part of
/// it would read as tools the server took away.
pub(crate) async fn read_whole_list<F, Fut>(mut post: F) -> Result<Value, String>
where
    F: FnMut(Value) -> Fut,
    Fut: Future<Output = Result<(u16, Value), UpstreamError>>,
{
    let mut tools: Vec<Value> = Vec::new();
    let mut bytes = 0usize;
    let mut cursor: Option<Value> = None;
    let mut asked: HashSet<String> = HashSet::new();
    for page in 0..MAX_COMPARE_PAGES {
        let (_status, answer) = post(list_body(page, cursor.as_ref()))
            .await
            .map_err(|e| format!("tools/list: {e}"))?;
        if answer.get("error").is_some() {
            let msg = answer
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("upstream_error");
            return Err(format!("MCP upstream error: {msg}"));
        }
        let listed = answer
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .ok_or_else(|| "tools/list: the answer has no tools array".to_string())?;
        for tool in listed {
            let card = card_of(tool);
            bytes = bytes.saturating_add(json_bytes(&card));
            if bytes > MAX_DISCOVER_BYTES || tools.len() >= MAX_COMPARE_TOOLS {
                return Err(DISCOVER_LIST_TOO_LARGE.to_string());
            }
            tools.push(card);
        }
        match answer
            .pointer("/result/nextCursor")
            .filter(|c| !c.is_null())
        {
            Some(next) if asked.insert(next.to_string()) => cursor = Some(next.clone()),
            Some(_) => return Err(DISCOVER_LIST_TOO_LARGE.to_string()),
            None => return Ok(json!({ "jsonrpc": "2.0", "id": 2, "result": { "tools": tools } })),
        }
    }
    Err(DISCOVER_LIST_TOO_LARGE.to_string())
}

/// A tool with only the fields Vauban reads. What is not an object is kept
/// as it is: web leaves it out.
fn card_of(tool: &Value) -> Value {
    let Some(card) = tool.as_object() else {
        return Value::Null;
    };
    let kept: Map<String, Value> = CARD_FIELDS
        .iter()
        .filter_map(|f| card.get(*f).map(|v| ((*f).to_string(), v.clone())))
        .collect();
    Value::Object(kept)
}

/// Whether the server's `initialize` answer names a protocol version Vauban
/// does not speak, or refuses the one Vauban asked for.
pub(crate) fn unknown_version(answer: &Value) -> bool {
    if answer
        .pointer("/error/data/supported")
        .is_some_and(Value::is_array)
    {
        return true;
    }
    crate::protocol_version::answered(
        answer.pointer("/result/protocolVersion"),
        crate::protocol_version::LATEST,
    )
    .is_err()
}

/// The administrator a discovery is signed for, the asset's signing key
/// (vault ciphertext), and the public key its page shows.
#[derive(Clone)]
pub(crate) struct DiscoverIdentity {
    pub user_name: String,
    pub key_blob: Vec<u8>,
    pub public_key: String,
}

/// The identities web sent for discoveries still to come, with the time
/// each came.
pub(crate) type WaitingIdentities = HashMap<String, (DiscoverIdentity, f64)>;

/// Sign the discovery `session_id` of `user_id` with the asset's key.
pub(crate) fn sign(
    who: &DiscoverIdentity,
    seed: &str,
    user_id: &str,
    session_id: &str,
    asset_id: &str,
) -> Result<ForwardedIdentity, vault::SecretError> {
    let clear = ForwardedIdentity::new(user_id, &who.user_name, session_id)
        .map_err(vault::SecretError::Failed)?;
    let signer = identity_jwt::IdentitySigner::from_seed_b64(
        seed,
        user_id,
        &who.user_name,
        session_id,
        asset_id,
    )
    .map_err(vault::SecretError::Failed)?;
    vault::check_public_key(&signer, &who.public_key)?;
    Ok(clear.signed(signer))
}

impl GatewayState {
    /// Keep the identity sent for a coming discovery, bounded and dropped
    /// when old, like a visit's signing key.
    pub(crate) fn keep_discover_identity(&self, sid: String, who: DiscoverIdentity, now: f64) {
        let mut g = self.lock_inner();
        g.discover_identities
            .retain(|_, (_, at)| now - *at <= crate::PARTS_KEEP_SECS);
        if g.discover_identities.len() >= crate::MAX_PENDING_PARTS_VISITS
            && !g.discover_identities.contains_key(&sid)
        {
            warn!(session_id = %sid, "discovery identity dropped: too many waiting");
            g.discover_identity_dropped = Some(now);
            return;
        }
        g.discover_identities.insert(sid, (who, now));
    }

    /// The identity sent for this discovery, if one came; taken once.
    /// `Err`: none is here but one was dropped lately, maybe this one: the
    /// discovery must not be made unsigned.
    pub(crate) fn take_discover_identity(
        &self,
        sid: &str,
        now: f64,
    ) -> Result<Option<DiscoverIdentity>, &'static str> {
        let mut g = self.lock_inner();
        match g.discover_identities.remove(sid) {
            Some((who, _)) => Ok(Some(who)),
            None => match g.discover_identity_dropped {
                Some(at) if now - at <= crate::PARTS_KEEP_SECS => {
                    Err("too many discoveries at once, try again")
                }
                _ => Ok(None),
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn paged(pages: Vec<Value>) -> impl FnMut(Value) -> std::future::Ready<Posted> {
        let mut pages = pages.into_iter();
        move |_| std::future::ready(Ok((200, pages.next().unwrap_or(Value::Null))))
    }
    type Posted = Result<(u16, Value), UpstreamError>;

    fn page(names: &[&str], next: Option<&str>) -> Value {
        let tools: Vec<Value> = names.iter().map(|n| json!({ "name": n })).collect();
        json!({"result": {"tools": tools, "nextCursor": next}})
    }

    #[tokio::test]
    async fn every_page_of_the_list_is_read() {
        let mut bodies = Vec::new();
        let mut pages = vec![page(&["a", "b"], Some("p2")), page(&["c"], None)].into_iter();
        let all = read_whole_list(|body| {
            bodies.push(body);
            std::future::ready(Ok((200, pages.next().unwrap())))
        })
        .await
        .unwrap();
        let names: Vec<&str> = all["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert_eq!(bodies[0]["params"], json!({}));
        assert_eq!(bodies[1]["params"], json!({"cursor": "p2"}));
    }

    #[tokio::test]
    async fn a_list_that_never_ends_or_repeats_a_cursor_is_refused_whole() {
        let same = vec![page(&["a"], Some("x")), page(&["b"], Some("x"))];
        assert_eq!(
            read_whole_list(paged(same)).await.unwrap_err(),
            DISCOVER_LIST_TOO_LARGE
        );
        let endless = (0..MAX_COMPARE_PAGES + 5)
            .map(|i| page(&["a"], Some(&format!("c{i}"))))
            .collect();
        assert_eq!(
            read_whole_list(paged(endless)).await.unwrap_err(),
            DISCOVER_LIST_TOO_LARGE
        );
    }

    /// At the bound the list passes, one byte over it is refused.
    #[tokio::test]
    async fn limit_a_list_over_one_message_is_refused() {
        let empty = json_bytes(&json!({"name": "a", "description": ""}));
        let of = |n: usize| json!({"result": {"tools": [{"name": "a", "description": "d".repeat(n - empty)}]}});
        assert!(
            read_whole_list(paged(vec![of(MAX_DISCOVER_BYTES)]))
                .await
                .is_ok()
        );
        assert_eq!(
            read_whole_list(paged(vec![of(MAX_DISCOVER_BYTES + 1)]))
                .await
                .unwrap_err(),
            DISCOVER_LIST_TOO_LARGE
        );
    }

    /// A thousand tools pass, over several pages too; one more is refused.
    #[tokio::test]
    async fn limit_a_discovery_of_one_thousand_tools_passes_and_one_more_is_refused() {
        let listed = |n: usize| {
            let first = page(&vec!["a"; 600], Some("n"));
            read_whole_list(paged(vec![first, page(&vec!["b"; n - 600], None)]))
        };
        let whole = listed(MAX_COMPARE_TOOLS).await.unwrap();
        assert_eq!(whole["result"]["tools"].as_array().unwrap().len(), 1000);
        let over = listed(MAX_COMPARE_TOOLS + 1).await;
        assert_eq!(over.unwrap_err(), DISCOVER_LIST_TOO_LARGE);
    }

    #[tokio::test]
    async fn an_error_or_a_broken_page_fails_the_whole_list() {
        for (second, want) in [
            (
                json!({"error": {"message": "no"}}),
                "MCP upstream error: no",
            ),
            (json!({"error": 3}), "MCP upstream error: upstream_error"),
            (
                json!({"result": {}}),
                "tools/list: the answer has no tools array",
            ),
        ] {
            let pages = vec![page(&["a"], Some("n")), second];
            assert_eq!(read_whole_list(paged(pages)).await.unwrap_err(), want);
        }
        let err = read_whole_list(|_| {
            std::future::ready(Err::<(u16, Value), _>(UpstreamError::Timeout(
                Duration::from_secs(1),
            )))
        })
        .await
        .unwrap_err();
        assert!(err.starts_with("tools/list: "), "{err}");
    }

    #[test]
    fn only_the_fields_vauban_reads_are_kept() {
        let card = card_of(&json!({"name": "a", "_meta": {"x": 1}, "title": "T", "odd": 2}));
        assert_eq!(card, json!({"name": "a", "title": "T"}));
        assert_eq!(card_of(&json!("text")), Value::Null);
    }

    #[test]
    fn a_version_vauban_does_not_speak_is_seen() {
        for (answer, unknown) in [
            (json!({"result": {"protocolVersion": "2025-03-26"}}), false),
            (json!({"result": {"protocolVersion": "2024-11-05"}}), false),
            (json!({"result": {}}), false),
            (json!({"result": {"protocolVersion": "2099-01-01"}}), true),
            (json!({"result": {"protocolVersion": 7}}), true),
            (
                json!({"error": {"code": crate::rpc_codes::INVALID_PARAMS, "data": {"supported": ["2099-01-01"]}}}),
                true,
            ),
            (json!({"error": {"message": "no"}}), false),
        ] {
            assert_eq!(unknown_version(&answer), unknown, "{answer}");
        }
    }

    proptest! {
        /// Whatever the pages, the list is every tool in order, or refused.
        #[test]
        fn prop_a_paged_list_is_whole_or_refused(sizes in prop::collection::vec(0usize..6, 1..40)) {
            let n = sizes.len();
            let mut next = 0usize;
            let pages: Vec<Value> = sizes.iter().enumerate().map(|(i, s)| {
                let tools: Vec<Value> = (0..*s).map(|_| { next += 1; json!({"name": format!("t{next}")}) }).collect();
                json!({"result": {"tools": tools, "nextCursor": (i + 1 < n).then(|| format!("c{i}"))}})
            }).collect();
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let got = rt.block_on(read_whole_list(paged(pages)));
            if n <= MAX_COMPARE_PAGES {
                prop_assert_eq!(got.unwrap()["result"]["tools"].as_array().unwrap().len(), next);
            } else {
                prop_assert!(got.is_err());
            }
        }
    }
}
