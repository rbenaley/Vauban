//! An action on MCP that began reaches its end, even when the browser leaves.
//!
//! A handler is dropped at its next wait when the client closes the
//! connection or the page's time limit passes. An administrator's action on
//! an MCP server, visit or rule, that was audited or that already closed one
//! visit of three, must not stop there: it runs on a task of its own, and
//! only the answer is lost.
//!
//! An action on anything else is not changed: it stops where it stopped
//! before. When it may take away the right of an MCP visit (a user, a group,
//! an API key), only the MCP visits are looked at again. A group deleted with
//! its MCP rules, one an MCP server joins or leaves, or one with an MCP rule
//! a user joins, is an action on MCP:
//! it is in the audit log before it is made.
//!
//! Opening a visit is the exception: an open nobody waits for any more must
//! end, not leave a visit behind, so the routes that open one are not here.

use crate::AppState;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use diesel::{ExpressionMethods, OptionalExtension, QueryDsl};
use diesel_async::RunQueryDsl;
use tracing::Instrument;
use uuid::Uuid;

/// Pages and calls that serve MCP and nothing else.
const MCP_ONLY: [&str; 3] = [
    "/sessions/mcp/",
    "/sessions/mcp-hitl/",
    "/sessions/contestations/",
];

/// Actions on users, groups, keys, rules, assets and sessions of any
/// protocol: they may take away the right of an MCP visit.
const SHARED: [&str; 9] = [
    "/assets/manage",
    "/assets/access",
    "/accounts/users",
    "/accounts/groups",
    "/accounts/apikeys",
    "/sessions/",
    "/api/v1/accounts",
    "/api/v1/groups",
    "/api/v1/assets",
];
const API_RULES: &str = "/api/v1/access-rules";
// Not `/api/v1/sessions` itself, which opens one.
const API_SESSIONS: &str = "/api/v1/sessions/";

/// Largest body read before the action begins (axum's own default).
const MAX_BODY: usize = 2 << 20;

/// What an action names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// MCP, by its route alone.
    Mcp,
    Asset(Uuid),
    Session(Uuid),
    Rule(Uuid),
    /// A group deleted, whose assets change, or that a user joins.
    Group(Uuid),
    /// An asset or a rule to create: its body says of which kind.
    New,
    /// Something of no protocol (a user, a group, an API key).
    Other,
}

/// The target of a state-changing request; `None`: not one of these actions.
fn target(method: &Method, path: &str) -> Option<Target> {
    if method.is_safe() {
        return None;
    }
    if MCP_ONLY.iter().any(|p| path.starts_with(p)) || path.ends_with("/contest") {
        return Some(Target::Mcp);
    }
    let named = |prefix: &str| {
        let rest = path.strip_prefix(prefix)?.strip_prefix('/')?;
        Uuid::parse_str(rest.split('/').next()?).ok()
    };
    if ["/assets/manage/new", "/api/v1/assets/manage", API_RULES]
        .contains(&path.trim_end_matches('/'))
    {
        return Some(Target::New);
    }
    let group = named("/assets/manage/groups").or_else(|| named("/accounts/groups"));
    if let Some(id) = group
        && ["/delete", "/add-asset", "/remove-asset", "/members"]
            .iter()
            .any(|p| path.trim_end_matches('/').ends_with(p))
    {
        return Some(Target::Group(id));
    }
    if let Some(id) = named("/assets/manage").or_else(|| named("/api/v1/assets/manage")) {
        return Some(Target::Asset(id));
    }
    if let Some(id) = named("/assets/access").or_else(|| named(API_RULES)) {
        return Some(Target::Rule(id));
    }
    let session = named("/sessions")
        .or_else(|| named("/sessions/approvals"))
        .or_else(|| named("/api/v1/sessions"));
    if let Some(id) = session {
        return Some(Target::Session(id));
    }
    (SHARED.iter().any(|p| path.starts_with(p))
        || path.starts_with(API_RULES)
        || path.starts_with(API_SESSIONS))
    .then_some(Target::Other)
}

/// Whether the target is an MCP server, visit or rule, or a group with one.
/// A database that does not answer says yes: the database may be back for the
/// action, and its audit line announced when the browser leaves.
async fn is_mcp(state: &AppState, target: Target) -> bool {
    use crate::schema::{access_rules, assets, proxy_sessions};
    let id = match target {
        Target::Mcp => return true,
        Target::New | Target::Other => return false,
        Target::Group(id) => return group_is_mcp(state, id).await,
        Target::Asset(id) | Target::Session(id) | Target::Rule(id) => id,
    };
    let Ok(mut conn) = state.db_pool.get().await else {
        return true;
    };
    let found = match target {
        Target::Asset(_) => assets::table
            .filter(assets::uuid.eq(id))
            .filter(assets::asset_type.eq(crate::models::asset::AssetType::Mcp))
            .select(assets::id)
            .first::<i32>(&mut conn)
            .await
            .optional(),
        Target::Rule(_) => access_rules::table
            .filter(access_rules::uuid.eq(id))
            .select(access_rules::allowed_protocols)
            .first::<Vec<Option<String>>>(&mut conn)
            .await
            .optional()
            .map(|p| {
                p.filter(|p| p.iter().flatten().any(|p| p == "mcp"))
                    .map(|_| 1)
            }),
        _ => proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(id))
            .filter(proxy_sessions::session_type.eq("mcp"))
            .select(proxy_sessions::id)
            .first::<i32>(&mut conn)
            .await
            .optional(),
    };
    !matches!(found, Ok(None))
}

/// Whether an MCP rule names the group, or an MCP server is in it. No answer
/// says yes, as in [`is_mcp`].
async fn group_is_mcp(state: &AppState, id: Uuid) -> bool {
    use crate::schema::{access_rules, asset_asset_groups, asset_groups, assets, vauban_groups};
    use diesel::dsl::{exists, select};
    use diesel::{BoolExpressionMethods, PgArrayExpressionMethods};
    let Ok(mut conn) = state.db_pool.get().await else {
        return true;
    };
    let of_assets = asset_groups::table
        .filter(asset_groups::uuid.eq(id))
        .select(asset_groups::id);
    let of_users = vauban_groups::table
        .filter(vauban_groups::uuid.eq(id))
        .select(vauban_groups::id);
    let rule = access_rules::table
        .filter(access_rules::allowed_protocols.contains(vec![Some("mcp")]))
        .filter(
            access_rules::asset_group_id
                .eq_any(of_assets)
                .or(access_rules::user_group_id.eq_any(of_users)),
        );
    let server = asset_asset_groups::table
        .inner_join(assets::table)
        .filter(asset_asset_groups::asset_group_id.eq_any(of_assets))
        .filter(assets::asset_type.eq(crate::models::asset::AssetType::Mcp));
    select(exists(rule).or(exists(server)))
        .get_result(&mut conn)
        .await
        .unwrap_or(true)
}

/// Whether the body of a group's form names an MCP server. No answer says
/// yes, as in [`group_is_mcp`].
async fn names_an_mcp_server(state: &AppState, body: &[u8]) -> bool {
    use crate::schema::assets;
    let named: Vec<Uuid> = url::form_urlencoded::parse(body)
        .filter(|(k, _)| k.starts_with("asset_uuid"))
        .filter_map(|(_, v)| Uuid::parse_str(v.trim()).ok())
        .collect();
    if named.is_empty() {
        return false;
    }
    let Ok(mut conn) = state.db_pool.get().await else {
        return true;
    };
    assets::table
        .filter(assets::uuid.eq_any(named))
        .filter(assets::asset_type.eq(crate::models::asset::AssetType::Mcp))
        .count()
        .get_result::<i64>(&mut conn)
        .await
        .map_or(true, |n| n > 0)
}

/// Whether the body makes an MCP asset or gives a rule MCP.
fn makes_mcp(body: &[u8]) -> bool {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        return json["asset_type"] == "mcp"
            || json["allowed_protocols"]
                .as_array()
                .is_some_and(|all| all.iter().any(|p| p == "mcp"));
    }
    url::form_urlencoded::parse(body).any(|(k, v)| k == "asset_type" && v.trim() == "mcp")
}

/// Looks at the MCP visits again when an action was left before its end.
struct Left(Option<AppState>);

impl Drop for Left {
    fn drop(&mut self) {
        if let Some(state) = self.0.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            std::mem::drop(rt.spawn(async move {
                crate::services::mcp_recheck::recheck_mcp_visits(&state).await;
            }));
        }
    }
}

/// Run an action on MCP on a task of its own. Its body is read first, so a
/// client that stops sending never holds a task.
pub async fn run_to_end(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(target) = target(req.method(), req.uri().path()) else {
        return next.run(req).await;
    };
    let caller = req.extensions().get::<super::auth::AuthUser>();
    if let Some(caller) = caller.map(|c| c.uuid.clone()) {
        // Known from here on, whatever becomes of the database.
        crate::services::session_termination::decided_by(&state, &caller).await;
    }
    let mut mcp = is_mcp(&state, target).await;
    let mut req = req;
    // A body that makes something: read it to know what. A rule changed over
    // the API may be given MCP the same way.
    let says_what = matches!(target, Target::New | Target::Group(_))
        || matches!(target, Target::Rule(_)) && req.uri().path().starts_with(API_RULES);
    if mcp || (says_what && !over_the_limit(&req)) {
        let (parts, body) = req.into_parts();
        let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        mcp = mcp
            || match target {
                Target::Group(_) => names_an_mcp_server(&state, &bytes).await,
                _ => makes_mcp(&bytes),
            };
        req = Request::from_parts(parts, Body::from(Bytes::clone(&bytes)));
    }
    if !mcp {
        let mut left = Left(Some(state));
        let answer = next.run(req).await;
        left.0 = None;
        return answer;
    }
    on_its_own_task(crate::services::mcp_change::change(next.run(req))).await
}

/// The client says its body is over the limit: the handler refuses it.
fn over_the_limit(req: &Request) -> bool {
    req.headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .is_some_and(|n| n > MAX_BODY)
}

async fn on_its_own_task(action: impl Future<Output = Response> + Send + 'static) -> Response {
    tokio::spawn(action.in_current_span())
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "an action stopped before its end");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ID: &str = "7b0c4a52-6a0c-4b63-9d43-0d5b1f1d2a11";

    #[test]
    fn an_action_is_known_by_what_it_names() {
        let id = Uuid::parse_str(ID).unwrap();
        for (path, want) in [
            ("/sessions/mcp/access/U/edit", Some(Target::Mcp)),
            ("/sessions/mcp/s/p/approve", Some(Target::Mcp)),
            ("/sessions/mcp/contestations/U/overturn", Some(Target::Mcp)),
            ("/sessions/U/contest", Some(Target::Mcp)),
            (
                "/assets/manage/U/approve-mcp-tools",
                Some(Target::Asset(id)),
            ),
            ("/assets/manage/U/edit", Some(Target::Asset(id))),
            ("/api/v1/assets/manage/U", Some(Target::Asset(id))),
            ("/assets/manage/new", Some(Target::New)),
            ("/api/v1/assets/manage", Some(Target::New)),
            ("/api/v1/access-rules", Some(Target::New)),
            ("/api/v1/access-rules/U", Some(Target::Rule(id))),
            ("/assets/access/U/delete", Some(Target::Rule(id))),
            ("/sessions/U/terminate", Some(Target::Session(id))),
            ("/sessions/approvals/U/revoke", Some(Target::Session(id))),
            ("/api/v1/sessions/U/terminate", Some(Target::Session(id))),
            ("/assets/manage/groups/U/delete", Some(Target::Group(id))),
            ("/assets/manage/groups/U/add-asset", Some(Target::Group(id))),
            (
                "/assets/manage/groups/U/remove-asset",
                Some(Target::Group(id)),
            ),
            ("/accounts/groups/U/delete", Some(Target::Group(id))),
            ("/accounts/groups/U/members", Some(Target::Group(id))),
            ("/assets/manage/groups/U/edit", Some(Target::Other)),
            ("/accounts/users/U", Some(Target::Other)),
            ("/accounts/groups/U/members/V/remove", Some(Target::Other)),
            ("/accounts/apikeys/U/revoke", Some(Target::Other)),
            ("/api/v1/groups/U/members", Some(Target::Other)),
            // These open a visit, or have nothing to do with one.
            ("/assets/U/connect-mcp", None),
            ("/api/v1/mcp/sessions", None),
            ("/api/v1/sessions", None),
            ("/mcp", None),
            ("/login", None),
        ] {
            let path = path.replace('U', ID);
            assert_eq!(target(&Method::POST, &path), want, "{path}");
            assert_eq!(target(&Method::GET, &path), None, "{path}");
        }
    }

    #[test]
    fn a_body_says_whether_it_makes_something_of_mcp() {
        for (body, want) in [
            (r#"{"allowed_protocols":["ssh","mcp"]}"#, true),
            (r#"{"asset_type":"mcp"}"#, true),
            ("name=a&asset_type=mcp", true),
            (r#"{"allowed_protocols":["ssh"],"name":"mcp"}"#, false),
            ("name=mcp&asset_type=ssh", false),
            ("asset_type=mcpx", false),
            ("", false),
            ("[1", false),
        ] {
            assert_eq!(makes_mcp(body.as_bytes()), want, "{body}");
        }
    }

    #[tokio::test]
    async fn an_action_that_panics_answers_an_error() {
        let broken = async { std::panic::panic_any("broken") };
        let status = on_its_own_task(broken).await.status();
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
