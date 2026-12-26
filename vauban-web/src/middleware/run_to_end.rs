//! An action that began reaches its end, even when the browser leaves.
//!
//! A handler is dropped at its next wait when the client closes the
//! connection or the page's time limit passes. An administrator's action
//! that was audited, or that already closed one visit of three, must not
//! stop there: it runs on a task of its own, and only the answer is lost.
//!
//! Opening a visit is the exception: an open nobody waits for any more must
//! end, not leave a visit behind, so the routes that open one are not here.

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tracing::Instrument;

/// Where every state-changing request runs to its end.
const ACTIONS: [&str; 10] = [
    "/assets/manage",
    "/assets/access",
    "/accounts/users",
    "/accounts/groups",
    "/accounts/apikeys",
    "/sessions/",
    "/api/v1/accounts",
    "/api/v1/access-rules",
    "/api/v1/assets",
    // Not `/api/v1/sessions` itself, which opens one.
    "/api/v1/sessions/",
];

/// Largest body read before the action begins (axum's own default).
const MAX_BODY: usize = 2 << 20;

fn runs_to_end(method: &Method, path: &str) -> bool {
    !method.is_safe() && ACTIONS.iter().any(|p| path.starts_with(p))
}

/// Run the request on its own task when it is an action. The body is read
/// first, so a client that stops sending never holds a task.
pub async fn run_to_end(req: Request, next: Next) -> Response {
    if !runs_to_end(req.method(), req.uri().path()) {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let req = Request::from_parts(parts, Body::from(bytes));
    let action = tokio::spawn(next.run(req).in_current_span());
    action.await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "an action stopped before its end");
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::{Router, routing::post};
    use std::sync::Arc;
    use tokio::sync::Notify;
    use tower::ServiceExt as _;

    #[test]
    fn actions_run_to_their_end_and_opens_do_not() {
        for path in [
            "/assets/manage/u/approve-mcp-tools",
            "/assets/access/u/edit",
            "/accounts/users/u",
            "/accounts/groups/u/members/v/remove",
            "/accounts/apikeys/u/revoke",
            "/sessions/mcp/access/u/edit",
            "/sessions/mcp/s/p/approve",
            "/sessions/mcp/contestations/u/overturn",
            "/sessions/u/terminate",
            "/api/v1/access-rules/u",
            "/api/v1/assets/manage/u",
            "/api/v1/sessions/u/terminate",
        ] {
            assert!(runs_to_end(&Method::POST, path), "{path}");
            assert!(!runs_to_end(&Method::GET, path), "{path}");
        }
        for open in [
            "/assets/u/connect-mcp",
            "/api/v1/mcp/sessions",
            "/api/v1/sessions",
            "/mcp",
            "/login",
        ] {
            assert!(!runs_to_end(&Method::POST, open), "{open}");
        }
    }

    /// The browser leaves in the middle: the action still ends.
    #[tokio::test]
    async fn an_action_left_by_its_browser_reaches_its_end() {
        for (path, ends) in [("/sessions/a", true), ("/open", false)] {
            let (started, go, done) = (
                Arc::new(Notify::new()),
                Arc::new(Notify::new()),
                Arc::new(Notify::new()),
            );
            let (s, g, d) = (started.clone(), go.clone(), done.clone());
            let app = Router::new()
                .route(
                    path,
                    post(move || async move {
                        s.notify_one();
                        g.notified().await;
                        d.notify_one();
                    }),
                )
                .layer(axum::middleware::from_fn(run_to_end));
            let req = Request::post(path).body(Body::empty()).unwrap();
            let call = tokio::spawn(app.oneshot(req));
            started.notified().await;
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled());
            go.notify_one();
            let end = tokio::time::timeout(std::time::Duration::from_millis(300), done.notified());
            assert_eq!(end.await.is_ok(), ends, "{path}");
        }
    }

    #[tokio::test]
    async fn attack_a_body_over_the_limit_begins_nothing() {
        let app = Router::new()
            .route("/sessions/a", post(|| async { "ran" }))
            .layer(axum::middleware::from_fn(run_to_end));
        for (size, want) in [
            (MAX_BODY, StatusCode::OK),
            (MAX_BODY + 1, StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let req = Request::post("/sessions/a")
                .body(Body::from(vec![b'a'; size]))
                .unwrap();
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), want);
        }
    }

    #[tokio::test]
    async fn an_action_that_panics_answers_an_error() {
        async fn broken() -> StatusCode {
            std::panic::panic_any("broken")
        }
        let app = Router::new()
            .route("/sessions/a", post(broken))
            .layer(axum::middleware::from_fn(run_to_end));
        let req = Request::post("/sessions/a").body(Body::empty()).unwrap();
        let status = app.oneshot(req).await.unwrap().status();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Both routers put it on every web and API route.
    #[test]
    fn the_server_and_the_test_router_apply_it() {
        for src in [
            include_str!("../main.rs"),
            include_str!("../../tests/common/mod.rs"),
        ] {
            assert_eq!(src.matches("run_to_end::run_to_end").count(), 1);
            let at = src.find("run_to_end::run_to_end").unwrap();
            assert!(src[..at].rfind(".merge(api_routes)").is_some());
        }
    }
}
