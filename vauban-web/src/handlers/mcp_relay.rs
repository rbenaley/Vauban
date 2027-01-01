//! Bare `POST /mcp`. No cookie, session, CSRF or Casbin.
//!
//! The body is not parsed. An allow-list of headers is forwarded on the
//! data pipe; the leaf authenticates the `vbw_` ticket.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use shared::ip_bucket::ip_bucket;
use tokio::sync::Semaphore;
use tower_http::timeout::TimeoutLayer;

use crate::ipc::mcp_pipe_writer::PipeRefused;
use crate::ipc::proxy_mcp_data::{RelayFailed, TunnelLimits};
use crate::middleware::client_addr::ClientAddr;
use crate::middleware::resolve_client_ip;

const FALLBACK_PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

const MAX_BODY: usize = 1_048_576;

/// A `vbw_` ticket is ~70 bytes; 8 KiB leaves room for any bearer.
pub const MAX_AUTHORIZATION_BYTES: usize = 8 * 1024;
pub const MAX_OTHER_HEADER_BYTES: usize = 1024;

const MCP_SESSION_ID: &str = "mcp-session-id";
const MCP_PROTOCOL_VERSION: &str = "mcp-protocol-version";

fn header_safe(value: &str) -> bool {
    value
        .chars()
        .all(|c| c == '\t' || (c >= ' ' && c != '\u{7f}'))
}

fn one(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .filter(|s| header_safe(s))
}

/// `true` when a forwarded header would not fit the relay message.
pub fn forwarded_headers_too_large(headers: &HeaderMap) -> bool {
    let over = |name: &str, cap: usize| headers.get_all(name).iter().any(|v| v.len() > cap);
    over(header::AUTHORIZATION.as_str(), MAX_AUTHORIZATION_BYTES)
        || [
            header::CONTENT_TYPE.as_str(),
            header::ACCEPT.as_str(),
            MCP_SESSION_ID,
            MCP_PROTOCOL_VERSION,
        ]
        .into_iter()
        .any(|name| over(name, MAX_OTHER_HEADER_BYTES))
}

/// Client address for the hop-2 rate keys, the per-IP tunnel cap and
/// the leaf's `client_ip`. `X-Forwarded-For` counts only when the TCP
/// peer is a trusted proxy.
pub fn hop2_client_ip(state: &crate::AppState, headers: &HeaderMap, connect: SocketAddr) -> IpAddr {
    let trusted = state.config.security.parsed_trusted_proxies();
    resolve_client_ip(headers, connect.ip(), &trusted)
}

pub async fn relay_mcp(
    State(state): State<crate::AppState>,
    client_addr: ClientAddr,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    if forwarded_headers_too_large(&headers) {
        return StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE.into_response();
    }
    let client_ip = hop2_client_ip(&state, &headers, client_addr.0);
    let Some(proxy) = state.proxy_mcp.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(data) = proxy.data() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(authorization) = one(&headers, header::AUTHORIZATION) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let content_type = one(&headers, header::CONTENT_TYPE).unwrap_or_default();
    let accept = one(&headers, header::ACCEPT).unwrap_or_default();
    let mcp_session_id = one(&headers, header::HeaderName::from_static(MCP_SESSION_ID));
    let mcp_protocol_version = one(
        &headers,
        header::HeaderName::from_static(MCP_PROTOCOL_VERSION),
    );
    match data
        .relay(crate::ipc::proxy_mcp_data::RelayRequest {
            client_ip: client_ip.to_string(),
            authorization,
            content_type,
            accept,
            mcp_session_id,
            mcp_protocol_version,
            body: body.to_vec(),
        })
        .await
    {
        Ok(relayed) => {
            let mut response = Response::builder().status(relayed.status);
            if !relayed.content_type.is_empty()
                && let Ok(value) = relayed.content_type.parse::<header::HeaderValue>()
            {
                response = response.header(header::CONTENT_TYPE, value);
            }
            if let Some(sid) = relayed.mcp_session_id.filter(|s| header_safe(s))
                && let Ok(value) = sid.parse::<header::HeaderValue>()
            {
                response = response.header(MCP_SESSION_ID, value);
            }
            response
                .body(axum::body::Body::from(relayed.body))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(RelayFailed::NotSent(PipeRefused::Busy)) => relay_busy(RELAY_BUSY_SENTENCE),
        Err(e) => {
            tracing::debug!(error = %e, "MCP relay has no answer");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

/// `[mcp].enabled = false`: hop 2 is closed before anything of the request
/// is counted, read or queued. No proxy runs to refuse it.
async fn mcp_enabled_gate(
    State(state): State<crate::AppState>,
    request: Request,
    next: Next,
) -> Response {
    if !state.config.mcp.enabled {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    next.run(request).await
}

fn peer_addr(request: &Request) -> SocketAddr {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(FALLBACK_PEER, |info| info.0)
}

/// Tunnel caps from `[mcp]`.
pub fn tunnel_limits(state: &crate::AppState) -> TunnelLimits {
    TunnelLimits {
        max_total: state.config.mcp.max_tunnels as usize,
        max_per_ip: state.config.mcp.max_tunnels_per_ip as usize,
    }
}

/// `GET /mcp/tunnel` has no outer credential to strip. A denied client
/// IP is refused here, before the upgrade opens a leaf tunnel.
async fn mcp_tunnel_gate(
    State(state): State<crate::AppState>,
    request: Request,
    next: Next,
) -> Response {
    let client_ip = hop2_client_ip(&state, request.headers(), peer_addr(&request));
    if state.client_acl.is_enabled() && !state.client_acl.permits(client_ip) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let limit = state.config.mcp.relay_rate_limit_per_minute;
    let key = format!("mcp-tunnel:{}", ip_bucket(&client_ip.to_string()));
    match state.rate_limiter.check(&key, limit).await {
        Ok(result) if !result.allowed => return StatusCode::TOO_MANY_REQUESTS.into_response(),
        Ok(_) => {}
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    let limits = tunnel_limits(&state);
    if let Some(data) = state.proxy_mcp.as_ref().and_then(|proxy| proxy.data())
        && (data.tunnel_count() >= limits.max_total
            || data.tunnels_for_ip(&client_ip.to_string()) >= limits.max_per_ip)
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    next.run(request).await
}

/// Most relays of one bearer (one visit's ticket) in flight at once: one
/// agent cannot hold the relays every visit shares. Twice what the leaf
/// runs for one visit (8): the leaf refuses the ones in between at once,
/// each under its own `id`, which an MCP client can tie to the call and
/// retry. This gate has not read the body: its 503 names no request.
pub const RELAY_MAX_INFLIGHT_PER_BEARER: usize = 16;

/// `error.data.reason` of a relay refused because too many are in flight
/// (wire, frozen; the leaf answers the same).
pub const RELAY_BUSY: &str = "relay_busy";

/// What the agent reads when its own visit has too many relays in flight
/// (wire, frozen; the leaf's sentence).
pub const VISIT_BUSY_SENTENCE: &str =
    "Too many requests of this session are in flight; retry once one of them has been answered.";

/// What the agent reads when every relay slot is taken (wire, frozen;
/// the leaf's sentence).
pub const RELAY_BUSY_SENTENCE: &str = "Vauban is relaying too many requests; retry in a moment.";

/// `-32029`: the JSON-RPC code of a request to retry (the leaf's
/// `rpc_codes::RATE_LIMITED`).
const RATE_LIMITED: i32 = -32029;

/// 503 with the JSON-RPC answer the agent reads: `-32029`, reason
/// [`RELAY_BUSY`], `sentence`. Answered at once, never queued.
pub fn relay_busy(sentence: &str) -> Response {
    to_retry(StatusCode::SERVICE_UNAVAILABLE, RELAY_BUSY, sentence)
}

/// `error.data.reason` past `relay_rate_limit_per_minute` (wire, frozen).
pub const RELAY_RATE: &str = "rate_limited";

/// What the agent reads then (wire, frozen).
pub const RELAY_RATE_SENTENCE: &str =
    "Too many requests from this address; wait a few seconds, then retry.";

fn to_retry(status: StatusCode, reason: &str, sentence: &str) -> Response {
    let answer = serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": RATE_LIMITED,
            "message": "rate_limited",
            "data": { "reason": reason, "message": sentence },
        },
    });
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        answer.to_string(),
    )
        .into_response()
}

/// Relays in flight per bearer, keyed by the BLAKE3 of the ticket as the
/// leaf reads it (the ticket itself is never kept).
#[derive(Default)]
pub struct BearerSlots(Mutex<HashMap<[u8; 32], usize>>);

/// One relay of a bearer in flight; given back on drop.
pub struct BearerSlot {
    slots: Arc<BearerSlots>,
    key: [u8; 32],
}

impl BearerSlots {
    /// A slot for one more relay of `authorization`; `None` past
    /// [`RELAY_MAX_INFLIGHT_PER_BEARER`].
    pub fn take(self: &Arc<Self>, authorization: &[u8]) -> Option<BearerSlot> {
        let key = bearer_slot_key(authorization);
        let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let n = map.entry(key).or_default();
        if *n >= RELAY_MAX_INFLIGHT_PER_BEARER {
            return None;
        }
        *n += 1;
        Some(BearerSlot {
            slots: Arc::clone(self),
            key,
        })
    }

    /// Bearers with a relay in flight now.
    pub fn bearers(&self) -> usize {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

/// The slot key of an `Authorization` header: the ticket exactly as the
/// leaf reads it (`strip_prefix("Bearer ")` then `trim()`), so spellings
/// the leaf takes for one visit share one count. A header the leaf reads
/// no ticket from keeps its own bytes (tagged apart): it reaches no visit.
pub fn bearer_slot_key(authorization: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    // `HeaderValue::to_str` at the leaf: visible ASCII and tabs only.
    let readable = authorization
        .iter()
        .all(|&b| b == b'\t' || (32..127).contains(&b));
    match std::str::from_utf8(authorization)
        .ok()
        .filter(|_| readable)
        .and_then(|h| h.strip_prefix("Bearer "))
    {
        Some(rest) => hasher.update(b"ticket\0").update(rest.trim().as_bytes()),
        None => hasher.update(b"raw\0").update(authorization),
    };
    *hasher.finalize().as_bytes()
}

impl Drop for BearerSlot {
    fn drop(&mut self) {
        let mut map = self.slots.0.lock().unwrap_or_else(|p| p.into_inner());
        let n = map.entry(self.key).or_default();
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(&self.key);
        }
    }
}

/// Longest wait for the whole body of a relay (408 past it).
pub const RELAY_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Most bodies of one client address (an IPv6 /64) being received at once.
pub const RELAY_MAX_READS_PER_IP: usize = 32;

/// Bodies being received per client address; one is given back on drop.
#[derive(Default)]
pub struct BodyReads(Mutex<HashMap<String, usize>>);

/// One body being received.
pub struct BodyRead {
    reads: Arc<BodyReads>,
    ip: String,
}

impl BodyReads {
    /// Room for one more body from `ip`; `None` past
    /// [`RELAY_MAX_READS_PER_IP`].
    pub fn take(self: &Arc<Self>, ip: String) -> Option<BodyRead> {
        let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let n = map.entry(ip.clone()).or_default();
        if *n >= RELAY_MAX_READS_PER_IP {
            return None;
        }
        *n += 1;
        Some(BodyRead {
            reads: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for BodyRead {
    fn drop(&mut self) {
        let mut map = self.reads.0.lock().unwrap_or_else(|p| p.into_inner());
        let n = map.entry(std::mem::take(&mut self.ip)).or_default();
        *n = n.saturating_sub(1);
        map.retain(|_, n| *n > 0);
    }
}

/// What a relay passes before it takes a slot every visit shares: the rate
/// limit of its address, a ticket (checked by the leaf), and its whole
/// body, received within [`RELAY_BODY_TIMEOUT`]. A client that never sends
/// its body holds none of those slots.
async fn relay_body_gate(
    State(state): State<crate::AppState>,
    reads: Arc<BodyReads>,
    request: Request,
    next: Next,
) -> Response {
    // Only a POST is relayed: any other method is the router's 405.
    if request.method() != axum::http::Method::POST {
        return next.run(request).await;
    }
    let ip = hop2_client_ip(&state, request.headers(), peer_addr(&request));
    let ip = ip_bucket(&ip.to_string());
    let limit = state.config.mcp.relay_rate_limit_per_minute;
    match state.rate_limiter.check(&format!("mcp:{ip}"), limit).await {
        Ok(result) if !result.allowed => {
            return to_retry(
                StatusCode::TOO_MANY_REQUESTS,
                RELAY_RATE,
                RELAY_RATE_SENTENCE,
            );
        }
        Ok(_) => {}
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    if forwarded_headers_too_large(request.headers()) {
        return StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE.into_response();
    }
    if !request.headers().contains_key(header::AUTHORIZATION) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(reading) = reads.take(ip) else {
        return relay_busy(RELAY_BUSY_SENTENCE);
    };
    let (parts, body) = request.into_parts();
    let received = tokio::time::timeout(
        crate::waits::wait(RELAY_BODY_TIMEOUT),
        axum::body::to_bytes(body, MAX_BODY),
    )
    .await;
    drop(reading);
    match received {
        Ok(Ok(bytes)) => next.run(Request::from_parts(parts, bytes.into())).await,
        // Over the cap, or the connection broke while it was sent.
        Ok(Err(_)) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

/// `relay_max_inflight` relays at once, and
/// [`RELAY_MAX_INFLIGHT_PER_BEARER`] per bearer. One more is answered
/// 503 [`RELAY_BUSY`] at once, it does not queue.
async fn relay_inflight_gate(
    permits: Arc<Semaphore>,
    bearers: Arc<BearerSlots>,
    request: Request,
    next: Next,
) -> Response {
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .map(|v| v.as_bytes().to_vec())
        .unwrap_or_default();
    let Some(_slot) = bearers.take(&presented) else {
        return relay_busy(VISIT_BUSY_SENTENCE);
    };
    let Ok(_permit) = permits.try_acquire_owned() else {
        return relay_busy(RELAY_BUSY_SENTENCE);
    };
    next.run(request).await
}

/// Hop-2 routes outside the cookie, CSRF, auth and Casbin layers.
/// `ip_acl` is the outermost layer. The WebSocket has no timeout.
pub fn mcp_bare_router(state: &crate::AppState) -> Router<crate::AppState> {
    let permits = Arc::new(Semaphore::new(state.config.mcp.relay_max_inflight as usize));
    let bearers = Arc::new(BearerSlots::default());
    let reads = Arc::new(BodyReads::default());
    let mcp_http = Router::new()
        .route("/mcp", post(relay_mcp))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            std::time::Duration::from_secs(state.config.mcp.relay_timeout_seconds),
        ))
        .layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                relay_inflight_gate(Arc::clone(&permits), Arc::clone(&bearers), request, next)
            },
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            move |state: State<crate::AppState>, request: Request, next: Next| {
                relay_body_gate(state, Arc::clone(&reads), request, next)
            },
        ));
    let mcp_ws = Router::new()
        .route(
            "/mcp/tunnel",
            get(crate::handlers::websocket::mcp_tunnel_ws),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            mcp_tunnel_gate,
        ));
    mcp_http
        .merge(mcp_ws)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            mcp_enabled_gate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::ip_acl::ip_acl_middleware,
        ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn with(name: &'static str, len: usize) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_str(&"a".repeat(len)).unwrap());
        headers
    }

    /// Unit (M3): a bearer holds sixteen relays, the next is refused,
    /// another bearer still gets one, and every slot is given back.
    #[test]
    fn a_bearers_relays_are_capped_and_given_back() {
        let slots = Arc::new(BearerSlots::default());
        let held: Vec<_> = (0..RELAY_MAX_INFLIGHT_PER_BEARER)
            .map(|_| slots.take(b"Bearer vbw_a").unwrap())
            .collect();
        assert!(slots.take(b"Bearer vbw_a").is_none());
        let other = slots.take(b"Bearer vbw_b").expect("per bearer");
        drop(held);
        drop(other);
        assert_eq!(slots.bearers(), 0, "every slot given back");
        assert!(slots.take(b"Bearer vbw_a").is_some());
        assert_eq!(RELAY_MAX_INFLIGHT_PER_BEARER, 16);
    }

    /// Attack (M3): the leaf reads the ticket as
    /// `strip_prefix("Bearer ").trim()`: spaces or tabs around it name the
    /// same visit there, so they share one slot count here.
    #[test]
    fn attack_whitespace_variants_of_a_bearer_share_its_cap() {
        let slots = Arc::new(BearerSlots::default());
        let variants: [&[u8]; 4] = [
            b"Bearer vbw_a",
            b"Bearer  vbw_a",
            b"Bearer vbw_a ",
            b"Bearer \tvbw_a\t ",
        ];
        let held: Vec<_> = (0..RELAY_MAX_INFLIGHT_PER_BEARER)
            .map(|i| slots.take(variants[i % variants.len()]).unwrap())
            .collect();
        for variant in variants {
            assert!(
                slots.take(variant).is_none(),
                "{:?} is the same ticket at the leaf",
                String::from_utf8_lossy(variant)
            );
        }
        assert!(slots.take(b"Bearer vbw_b").is_some(), "another ticket");
        drop(held);
    }

    /// Invariant: a header the leaf reads no ticket from never shares a
    /// count with a ticket, whatever its bytes.
    #[test]
    fn a_header_without_a_ticket_never_shares_a_tickets_count() {
        assert_ne!(bearer_slot_key(b"vbw_a"), bearer_slot_key(b"Bearer vbw_a"));
        assert_ne!(
            bearer_slot_key(b"bearer vbw_a"),
            bearer_slot_key(b"Bearer vbw_a")
        );
        assert_ne!(
            bearer_slot_key("Bearer vbw_\u{e9}".as_bytes()),
            bearer_slot_key(b"Bearer vbw_")
        );
    }

    /// Wire (M3): the busy answer, byte for byte, as the agent reads it.
    #[tokio::test]
    async fn relay_busy_answers_are_frozen() {
        for (sentence, frozen) in [
            (
                VISIT_BUSY_SENTENCE,
                r#"{"error":{"code":-32029,"data":{"message":"Too many requests of this session are in flight; retry once one of them has been answered.","reason":"relay_busy"},"message":"rate_limited"},"id":null,"jsonrpc":"2.0"}"#,
            ),
            (
                RELAY_BUSY_SENTENCE,
                r#"{"error":{"code":-32029,"data":{"message":"Vauban is relaying too many requests; retry in a moment.","reason":"relay_busy"},"message":"rate_limited"},"id":null,"jsonrpc":"2.0"}"#,
            ),
        ] {
            let response = relay_busy(sentence);
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                response.headers().get(header::CONTENT_TYPE).unwrap(),
                "application/json"
            );
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert_eq!(std::str::from_utf8(&bytes).unwrap(), frozen);
        }
        assert_eq!(RELAY_BUSY, "relay_busy");
    }

    proptest::proptest! {
        /// Property (M3): any spaces and tabs around one ticket give the
        /// key of the ticket itself; two different tickets never share one.
        #[test]
        fn padding_a_ticket_never_gives_it_new_slots(
            ticket in "vbw_[A-Za-z0-9_-]{1,40}",
            other in "vbw_[A-Za-z0-9_-]{1,40}",
            before in "[ \t]{0,6}",
            after in "[ \t]{0,6}",
        ) {
            let padded = format!("Bearer {before}{ticket}{after}");
            let plain = format!("Bearer {ticket}");
            proptest::prop_assert_eq!(
                bearer_slot_key(padded.as_bytes()),
                bearer_slot_key(plain.as_bytes())
            );
            if other != ticket {
                let other = format!("Bearer {other}");
                proptest::prop_assert_ne!(
                    bearer_slot_key(other.as_bytes()),
                    bearer_slot_key(plain.as_bytes())
                );
            }
        }
    }

    #[test]
    fn authorization_cap_is_eight_kib() {
        assert!(!forwarded_headers_too_large(&with("authorization", 8192)));
        assert!(forwarded_headers_too_large(&with("authorization", 8193)));
    }

    #[test]
    fn other_forwarded_headers_cap_is_one_kib() {
        for name in [
            "content-type",
            "accept",
            MCP_SESSION_ID,
            MCP_PROTOCOL_VERSION,
        ] {
            assert!(!forwarded_headers_too_large(&with(name, 1024)), "{name}");
            assert!(forwarded_headers_too_large(&with(name, 1025)), "{name}");
        }
    }

    #[test]
    fn unforwarded_headers_are_not_capped_here() {
        assert!(!forwarded_headers_too_large(&with("x-unrelated", 4096)));
    }

    proptest::proptest! {
        #[test]
        fn header_cap_matches_length(len in 0usize..20_000) {
            proptest::prop_assert_eq!(
                forwarded_headers_too_large(&with("authorization", len)),
                len > MAX_AUTHORIZATION_BYTES
            );
            proptest::prop_assert_eq!(
                forwarded_headers_too_large(&with("accept", len)),
                len > MAX_OTHER_HEADER_BYTES
            );
        }
    }
}
