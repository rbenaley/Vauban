//! When a request may be sent again after the connection failed.
//!
//! A `tools/call` that may have left this machine is never sent twice:
//! the server may have run it already. The agent gets an error that says
//! so, and the shim keeps running.

use serde_json::{Value, json};
use std::future::Future;

/// Why no answer came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostError {
    pub text: String,
    /// The request may have reached Vauban: only `false` is certain.
    pub maybe_sent: bool,
}

impl PostError {
    pub fn maybe_sent(text: String) -> Self {
        Self {
            text,
            maybe_sent: true,
        }
    }
}

/// A failure before any byte of the request was written.
impl From<String> for PostError {
    fn from(text: String) -> Self {
        Self {
            text,
            maybe_sent: false,
        }
    }
}

impl From<&str> for PostError {
    fn from(text: &str) -> Self {
        text.to_string().into()
    }
}

/// `error.message` of a call whose outcome is not known (frozen).
pub const OUTCOME_UNKNOWN: &str = "vauban_outcome_unknown";

/// Methods that change nothing when they run twice. Anything else, a
/// batch included, counts as a call.
const REPEATABLE: [&str; 4] = [
    "initialize",
    "notifications/initialized",
    "ping",
    "tools/list",
];

fn repeatable(request: &Value) -> bool {
    request["method"]
        .as_str()
        .is_some_and(|m| REPEATABLE.contains(&m))
}

/// The answer to a call whose outcome is not known; empty for a message
/// without an `id`, which expects none.
fn outcome_unknown(request: &Value) -> String {
    match request.get("id").filter(|id| !id.is_null()) {
        Some(id) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32603,
                "message": OUTCOME_UNKNOWN,
                "data": {"message": "The connection was lost after the call was sent. It may have run. Check its effect before calling again."},
            },
        })
        .to_string(),
        None => String::new(),
    }
}

/// Post `request`, once more after a failure when `reconnect` and when
/// that cannot run it twice.
pub async fn relay<F, Fut>(request: &Value, reconnect: bool, mut post: F) -> Result<String, String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<String, PostError>>,
{
    let mut left = usize::from(reconnect);
    loop {
        match post().await {
            Ok(text) => return Ok(text),
            Err(e) if e.maybe_sent && !repeatable(request) => {
                tracing::warn!(error = %e.text, "connection lost after the request was sent, not sent again");
                return Ok(outcome_unknown(request));
            }
            Err(e) if left > 0 => {
                left -= 1;
                tracing::warn!(error = %e.text, "connection dropped, reconnecting once");
            }
            Err(e) => return Err(e.text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::cell::RefCell;

    /// Play `script` and count the posts.
    async fn play(
        request: &Value,
        reconnect: bool,
        script: Vec<Result<String, PostError>>,
    ) -> (Result<String, String>, usize) {
        let script = RefCell::new(script.into_iter());
        let posts = RefCell::new(0);
        let out = relay(request, reconnect, || {
            *posts.borrow_mut() += 1;
            let next = script.borrow_mut().next();
            async move { next.unwrap_or_else(|| Err("script over".into())) }
        })
        .await;
        (out, posts.into_inner())
    }

    fn call() -> Value {
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "pay"}})
    }

    #[tokio::test]
    async fn attack_a_call_that_may_have_been_sent_is_never_sent_again() {
        let lost = || Err(PostError::maybe_sent("send: closed".into()));
        let (out, posts) = play(&call(), true, vec![lost(), Ok("ran twice".into())]).await;
        assert_eq!(posts, 1);
        let out: Value = serde_json::from_str(&out.unwrap()).unwrap();
        assert_eq!(
            out,
            json!({"jsonrpc": "2.0", "id": 4, "error": {
                "code": -32603, "message": "vauban_outcome_unknown",
                "data": {"message": "The connection was lost after the call was sent. It may have run. Check its effect before calling again."}
            }})
        );
        // Not sent the first time, perhaps the second.
        let (out, posts) = play(&call(), true, vec![Err("tls".into()), lost()]).await;
        assert_eq!(posts, 2);
        assert!(out.unwrap().contains(OUTCOME_UNKNOWN));
        // A batch, or a method the shim does not know, counts as a call.
        for other in [json!([call()]), json!({"method": "tools/other"})] {
            let (out, posts) = play(&other, true, vec![lost()]).await;
            assert_eq!((out, posts), (Ok(String::new()), 1), "{other}");
        }
    }

    #[tokio::test]
    async fn what_was_not_sent_or_changes_nothing_is_sent_once_more() {
        let ok = || Ok("done".to_string());
        let (out, posts) = play(&call(), true, vec![Err("tls".into()), ok()]).await;
        assert_eq!((out, posts), (Ok("done".to_string()), 2));
        let list = json!({"id": 1, "method": "tools/list"});
        let lost = Err(PostError::maybe_sent("send".into()));
        let (out, posts) = play(&list, true, vec![lost, ok()]).await;
        assert_eq!((out, posts), (Ok("done".to_string()), 2));
        // The direct door never reconnects.
        let (out, posts) = play(&call(), false, vec![Err("tls".into()), ok()]).await;
        assert_eq!((out, posts), (Err("tls".to_string()), 1));
    }

    proptest! {
        /// Whatever fails, a call is posted again only while it was never
        /// possibly sent, and at most twice in all.
        #[test]
        fn a_call_is_possibly_sent_at_most_once(fails in proptest::collection::vec(any::<bool>(), 0..4)) {
            let script: Vec<_> = fails
                .iter()
                .map(|sent| Err(PostError { text: "x".into(), maybe_sent: *sent }))
                .collect();
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let (_, posts) = rt.block_on(play(&call(), true, script));
            prop_assert!(posts <= 2);
            prop_assert!(fails.iter().take(posts).filter(|s| **s).count() <= 1);
        }
    }
}
