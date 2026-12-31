// Relax strict clippy lints in test code where unwrap/expect/panic are idiomatic.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

//! MCP Streamable HTTP client over an already-connected TLS stream (brokered FD).
//! hyper HTTP/1.1: Content-Length, chunked and SSE responses, `Mcp-Session-Id`
//! carried across requests and re-brokered connections, one deadline per request.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as _, Incoming};
use hyper::client::conn::http1;
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST, HeaderName, HeaderValue};
use hyper::{Method, Request, Uri};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

/// Hop-2 / upstream MCP body cap (matches web `MAX_BODY_BYTES`).
pub const MAX_UPSTREAM_BODY_BYTES: usize = 1_048_576;
/// Deadline for `tools/call` (lock wait + request + response body).
pub const TOOLS_CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Deadline for every other method.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

const MCP_SESSION_ID: HeaderName = HeaderName::from_static("mcp-session-id");
/// Most memory one answer may take once parsed. A JSON value weighs far
/// more than its text: 1 MiB of `{"":0},` parses to about 100 MiB.
pub const MAX_PARSED_BYTES: usize = 32 << 20;

/// An estimate, on the high side, of the memory a JSON text takes once
/// parsed: its bytes, and each value and object it opens.
#[derive(Default)]
pub(crate) struct ParsedSize {
    in_string: bool,
    escaped: bool,
    bytes: usize,
}

impl ParsedSize {
    /// A map with one entry allocates a whole node.
    const OBJECT: usize = 700;
    /// A value, in an array that may hold twice its length.
    const VALUE: usize = 64;

    fn add(&mut self, text: &[u8]) {
        let mut n = text.len();
        for b in text {
            if std::mem::take(&mut self.escaped) {
                continue;
            }
            match b {
                b'\\' if self.in_string => self.escaped = true,
                b'"' => self.in_string = !self.in_string,
                _ if self.in_string => {}
                b'{' => n = n.saturating_add(Self::OBJECT),
                b'[' => n = n.saturating_add(4 * Self::VALUE),
                b',' => n = n.saturating_add(Self::VALUE),
                _ => {}
            }
        }
        self.bytes = self.bytes.saturating_add(n);
    }

    pub(crate) fn of(text: &[u8]) -> usize {
        let mut size = Self::default();
        size.add(text);
        size.bytes
    }
}

impl std::io::Write for ParsedSize {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.add(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// [`ParsedSize`] of a value already parsed.
pub(crate) fn value_memory(v: &Value) -> usize {
    let mut size = ParsedSize::default();
    // Writing a `Value` to a counter cannot fail.
    let _ = serde_json::to_writer(&mut size, v);
    size.bytes
}

const ACCEPT_MCP: HeaderValue = HeaderValue::from_static("application/json, text/event-stream");
const JSON: HeaderValue = HeaderValue::from_static("application/json");
pub(crate) const VAUBAN_USER_ID: HeaderName = HeaderName::from_static("x-vauban-user-id");
pub(crate) const VAUBAN_USER_NAME: HeaderName = HeaderName::from_static("x-vauban-user-name");
pub(crate) const VAUBAN_SESSION_ID: HeaderName = HeaderName::from_static("x-vauban-session-id");
const VAUBAN_IDENTITY: HeaderName = HeaderName::from_static(crate::identity_jwt::IDENTITY_HEADER);

/// Who is behind a visit, told to an upstream whose asset asks for it:
/// the Vauban user (UUID and username) and the visit UUID. Never the
/// visit ticket. The clear headers are for logs only; what an upstream
/// may trust is the signed `X-Vauban-Identity` ([`Self::signed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedIdentity {
    user_id: HeaderValue,
    user_name: HeaderValue,
    session_id: HeaderValue,
    signer: Option<Arc<crate::identity_jwt::IdentitySigner>>,
}

impl ForwardedIdentity {
    /// Refuses a blank value, or a user or session id that is not
    /// printable ASCII, so the visit is refused at open and no call leaves
    /// without its caller. The user name is sent encoded
    /// ([`encode_user_name`]): a directory name with accents still opens.
    pub fn new(user_id: &str, user_name: &str, session_id: &str) -> Result<Self, String> {
        let value = |what: &str, raw: &str| {
            if raw.trim().is_empty() {
                return Err(format!("{what} is empty"));
            }
            match HeaderValue::from_str(raw) {
                Ok(v) if raw.bytes().all(|b| b.is_ascii_graphic() || b == b' ') => Ok(v),
                _ => Err(format!("{what} cannot be sent in a header")),
            }
        };
        if user_name.trim().is_empty() {
            return Err("user name is empty".to_string());
        }
        Ok(Self {
            user_id: value("user id", user_id)?,
            user_name: value("user name", &encode_user_name(user_name))?,
            session_id: value("session id", session_id)?,
            signer: None,
        })
    }

    /// Every request also carries `X-Vauban-Identity`, signed by `signer`.
    pub fn signed(mut self, signer: crate::identity_jwt::IdentitySigner) -> Self {
        self.signer = Some(Arc::new(signer));
        self
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `X-Vauban-User-Name` value: the name's UTF-8 bytes, percent-encoded
/// (RFC 3986) except printable ASCII other than `%`. An ASCII name is sent
/// unchanged; `josé` is sent `jos%C3%A9`; a CR or LF can never split the
/// header. The upstream percent-decodes it.
pub fn encode_user_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if (b.is_ascii_graphic() || b == b' ') && b != b'%' {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Per-method upstream deadlines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    pub tools_call: Duration,
    pub other: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            tools_call: TOOLS_CALL_TIMEOUT,
            other: DEFAULT_TIMEOUT,
        }
    }
}

impl Timeouts {
    pub fn for_method(&self, method: &str) -> Duration {
        if method == "tools/call" {
            self.tools_call
        } else {
            self.other
        }
    }
}

/// `Host` value for the upstream (IPv6 literals bracketed).
pub fn upstream_authority(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpstreamError {
    #[error("the MCP server did not answer within {} s; the request may have run, check before sending it again", .0.as_secs())]
    Timeout(Duration),
    #[error("upstream connection closed before the request was sent: {0}")]
    NotSent(String),
    /// Another request held the connection until the deadline: this one
    /// was never written.
    #[error("upstream connection busy for {}s; request not sent", .0.as_secs())]
    Busy(Duration),
    #[error(
        "the connection to the MCP server was lost after the request was sent; it may have run, check before sending it again: {0}"
    )]
    Lost(String),
    #[error("upstream HTTP {status} without a JSON-RPC body")]
    Http { status: u16 },
    /// HTTP 404 with the error of a server that does not know the session
    /// ([`says_session_unknown`]): the request did not run. Never leaves
    /// [`Upstream::in_session`].
    #[error("the MCP server does not know this session")]
    SessionUnknown,
    /// HTTP 404 to a `tools/call`, and no word of the session: the server
    /// may have run it, then failed.
    #[error(
        "the MCP server answered HTTP 404 to this call without saying why; it may have run, check before sending it again"
    )]
    Unexplained404,
    #[error("upstream protocol error: {0}")]
    Protocol(String),
    #[error("{0}")]
    Unavailable(String),
    /// The server put a question to the client in the middle of a call. It
    /// would wait for an answer that never comes, and hold the visit.
    #[error(
        "the MCP server asked the client {0} while it ran this call. Vauban relays tools only: nobody was asked, and the call may have run in part"
    )]
    AskedClient(&'static str),
    /// The visit was ended or paused while this request waited for the
    /// connection: it was never written. Carries `terminated` or `suspended`.
    #[error("visit {0} before the request was sent")]
    Cut(&'static str),
}

impl UpstreamError {
    /// The request never reached the upstream: re-broker and resend is safe.
    pub fn retry_safe(&self) -> bool {
        matches!(self, Self::NotSent(_))
    }

    /// The request was never written to the upstream. Anything else may
    /// have reached it: a sealed step is then not run again.
    pub fn never_sent(&self) -> bool {
        matches!(
            self,
            Self::NotSent(_) | Self::Busy(_) | Self::Unavailable(_) | Self::Cut(_)
        )
    }

    /// The connection is gone; only idempotent methods may be replayed.
    pub fn is_dead(&self) -> bool {
        matches!(self, Self::NotSent(_) | Self::Lost(_))
    }

    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::Timeout(_) => "upstream_timeout",
            Self::Busy(_) => "upstream_busy",
            Self::NotSent(_) | Self::Lost(_) | Self::Unavailable(_) => "upstream_unavailable",
            Self::Http { .. } | Self::SessionUnknown | Self::Unexplained404 => {
                "upstream_http_error"
            }
            Self::Protocol(_) => "upstream_protocol_error",
            Self::AskedClient(_) => "upstream_asked_client",
            Self::Cut("suspended") => "session_suspended",
            Self::Cut(_) => "session_terminated",
        }
    }
}

struct Connection {
    sender: http1::SendRequest<Full<Bytes>>,
    driver: JoinHandle<()>,
    poisoned: bool,
    /// An exchange is being made. Still set when the next request takes
    /// the connection: the request that made it was dropped midway, and
    /// its answer may still come.
    midway: bool,
}

/// When one request must have its answer, and the whole time it was given
/// (said to the agent when it runs out).
#[derive(Debug, Clone, Copy)]
struct Limit {
    at: tokio::time::Instant,
    whole: Duration,
}

impl Connection {
    /// The connection must not carry another request. The driver is
    /// stopped, which closes the stream: nothing more is written to it.
    fn poison(&mut self) {
        self.poisoned = true;
        self.driver.abort();
    }
}

/// Said by every request refused on a poisoned connection, whatever
/// poisoned it (a deadline, or an SSE body left open).
const POISONED: &str = "connection poisoned; a new upstream connection is required";

impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// The MCP session a visit holds on the server. It outlives a connection.
///
/// A server that restarts forgets it and answers HTTP 404. No client is
/// there to say `initialize` again (the agent said it once), so Vauban
/// repeats the one the server had accepted, then sends the request.
#[derive(Clone, Default)]
pub struct McpSession {
    /// The server's `Mcp-Session-Id`.
    id: Option<HeaderValue>,
    /// The accepted `initialize`, and the protocol version answered to it.
    hello: Option<(Value, Value)>,
    /// The server answered 404 to `id`: to renew before the next request.
    lost: bool,
    /// Renewed, not told yet ([`Upstream::take_renewed`]).
    renewed: bool,
    /// The repeated `initialize` was accepted: only
    /// `notifications/initialized` is still to be sent.
    note_owed: bool,
}

/// One brokered upstream connection plus the MCP session it carries.
pub struct Upstream {
    conn: AsyncMutex<Connection>,
    authority: HeaderValue,
    session: Mutex<McpSession>,
    /// The server announced `notifications/tools/list_changed` in an SSE
    /// answer: a change signal, taken once by [`Upstream::take_list_changed`].
    list_changed: std::sync::atomic::AtomicBool,
    /// Held while this dead connection is replaced: the requests that met
    /// it wait for the one new connection instead of each asking for one.
    pub(crate) replacing: AsyncMutex<()>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Upstream(..)")
    }
}

/// The error of a 404 that says only that the session is unknown: "session
/// not found" (`-32001`), "invalid request" (`-32600`), or no code at all.
fn names_no_session(error: &Value) -> bool {
    error["code"]
        .as_i64()
        .is_none_or(|code| crate::rpc_codes::UPSTREAM_SESSION_UNKNOWN.contains(&code))
}

/// The body of a 404 with which a server says, in so many words, that it
/// does not know the session: a JSON-RPC error with one of the codes the
/// SDKs give it, that does not name the request. Under the request's own
/// `id` the same codes may be the answer of a call that ran (`-32001` is a
/// timeout in one SDK).
fn says_session_unknown(body: &Value, id: Option<&Value>) -> bool {
    body.get("result").is_none()
        && !body.get("id").zip(id).is_some_and(|(a, b)| same_id(a, b))
        && body["error"]["code"]
            .as_i64()
            .is_some_and(|code| crate::rpc_codes::UPSTREAM_SESSION_UNKNOWN.contains(&code))
}

/// Two ids that name one request: some servers give a number back as text, or
/// `2` as `2.0`.
fn same_id(a: &Value, b: &Value) -> bool {
    let number = |v: &Value| match v {
        Value::String(s) => s.trim().parse::<f64>().ok(),
        v => v.as_f64(),
    };
    a == b || number(a).zip(number(b)).is_some_and(|(a, b)| a == b)
}

impl Upstream {
    /// HTTP/1.1 handshake on an already-connected stream (no `connect`).
    pub async fn handshake<IO>(io: IO, authority: &str) -> Result<Self, UpstreamError>
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let authority = HeaderValue::from_str(authority)
            .map_err(|_| UpstreamError::Protocol("invalid upstream authority".into()))?;
        let (sender, conn) = http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| UpstreamError::NotSent(e.to_string()))?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Self {
            conn: AsyncMutex::new(Connection {
                sender,
                driver,
                poisoned: false,
                midway: false,
            }),
            authority,
            session: Mutex::default(),
            list_changed: Default::default(),
            replacing: AsyncMutex::new(()),
        })
    }

    /// `true` once after the server announced a tool list change.
    pub fn take_list_changed(&self) -> bool {
        self.list_changed
            .swap(false, std::sync::atomic::Ordering::Relaxed)
    }

    /// Keep the upstream `Mcp-Session-Id` when a dead connection is replaced.
    pub fn with_session_id(self, session_id: Option<HeaderValue>) -> Self {
        self.session().id = session_id;
        self
    }

    /// Keep the whole MCP session of a dead connection on this one.
    pub fn with_session(self, session: McpSession) -> Self {
        *self.session() = session;
        self
    }

    fn session(&self) -> MutexGuard<'_, McpSession> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn mcp_session(&self) -> McpSession {
        self.session().clone()
    }

    pub fn session_id(&self) -> Option<HeaderValue> {
        self.session().id.clone()
    }

    /// `true` once after the server forgot the session and got another.
    pub fn take_renewed(&self) -> bool {
        std::mem::take(&mut self.session().renewed)
    }

    /// POST `/mcp`. `timeout` covers the wait for the connection and the full
    /// response; on expiry the connection is poisoned so the next call re-brokers.
    ///
    /// The connection is also poisoned when the answer was found in an
    /// SSE body the upstream has not ended. The rest of that body is
    /// abandoned, so the stream still belongs to the first exchange: a
    /// second request must not be written into it. The next call gets
    /// `NotSent` without touching the wire.
    ///
    /// `identity` tells the upstream who is behind the visit.
    pub async fn post_as(
        &self,
        bearer: Option<&str>,
        identity: Option<&ForwardedIdentity>,
        body: &Value,
        timeout: Duration,
    ) -> Result<(u16, Value), UpstreamError> {
        self.post_guarded(bearer, identity, body, timeout, timeout, || Ok(()))
            .await
    }

    /// [`Self::post_as`] that asks `still_live` once it holds the
    /// connection, right before writing: a visit cut while this request
    /// waited its turn sends nothing. The turn is waited for `turn` at
    /// most (`Busy` past it), within `timeout`.
    pub async fn post_guarded(
        &self,
        bearer: Option<&str>,
        identity: Option<&ForwardedIdentity>,
        body: &Value,
        turn: Duration,
        timeout: Duration,
        still_live: impl Fn() -> Result<(), UpstreamError>,
    ) -> Result<(u16, Value), UpstreamError> {
        let start = tokio::time::Instant::now();
        let deadline = start + timeout;
        let turn = turn.min(timeout);
        let mut conn = tokio::time::timeout_at(start + turn, self.conn.lock())
            .await
            .map_err(|_| UpstreamError::Busy(turn))?;
        still_live()?;
        if conn.midway {
            conn.poison();
        }
        if conn.poisoned {
            return Err(UpstreamError::NotSent(POISONED.into()));
        }
        let limit = Limit {
            at: deadline,
            whole: timeout,
        };
        self.in_session(&mut conn, bearer, identity, body, limit, &still_live)
            .await
    }

    /// Send `body` in the MCP session, renewed first when the server has
    /// forgotten it. A 404 to a request that carried a session id says that
    /// the server knows no such session (MCP, "Session Management"): the
    /// request is sent once more, after `still_live`.
    ///
    /// A `tools/call` is sent again only when the server says so in words
    /// ([`says_session_unknown`]). A web framework answers 404 for reasons of
    /// its own, also after a tool ran: one approval would then run it twice.
    /// The agent reads that the call may have run
    /// ([`UpstreamError::Unexplained404`]).
    ///
    /// For the other methods, which change nothing, any 404 will do, except
    /// one that answers this very request with a result or an error of its
    /// own ([`names_no_session`]). Whatever is not sent again, the session is
    /// renewed before the next request, in case the server meant that.
    async fn in_session(
        &self,
        conn: &mut Connection,
        bearer: Option<&str>,
        identity: Option<&ForwardedIdentity>,
        body: &Value,
        limit: Limit,
        still_live: &impl Fn() -> Result<(), UpstreamError>,
    ) -> Result<(u16, Value), UpstreamError> {
        let hello = body["method"] == "initialize";
        let call = body["method"] == "tools/call";
        let mut renewed = false;
        loop {
            let lost = {
                let s = self.session();
                (s.lost && !hello).then(|| s.hello.clone()).flatten()
            };
            if let Some((again, version)) = lost {
                self.renew(conn, bearer, identity, &again, &version, limit)
                    .await?;
                renewed = true;
                still_live()?;
            }
            let carried = !hello && self.session_id().is_some();
            let out = self.send(conn, bearer, identity, body, limit).await;
            let (forgotten, again) = match &out {
                Ok((404, answer)) => {
                    let own = !body["id"].is_null() && answer["id"] == body["id"];
                    let ran = own && answer.get("result").is_some();
                    let its_own = own && answer.get("error").is_some_and(|e| !names_no_session(e));
                    (!ran, !call && !its_own)
                }
                Err(UpstreamError::SessionUnknown) => (true, true),
                Err(UpstreamError::Http { status: 404 }) => (true, !call),
                _ => (false, false),
            };
            let out = match out {
                Err(UpstreamError::Http { status: 404 }) if call && carried => {
                    Err(UpstreamError::Unexplained404)
                }
                Err(UpstreamError::SessionUnknown) => Err(UpstreamError::Http { status: 404 }),
                out => out,
            };
            if hello
                && let Ok((200..300, answer)) = &out
                && let Some(r) = answer.get("result")
            {
                let mut s = self.session();
                s.hello = Some((body.clone(), r["protocolVersion"].clone()));
                (s.lost, s.note_owed) = (false, false);
            }
            if !(forgotten && carried) {
                // The result of the request, or a server without sessions.
                if matches!(out, Ok((404, _)) | Err(UpstreamError::Http { status: 404 })) {
                    self.session().lost = false;
                }
                return out;
            }
            {
                let mut s = self.session();
                s.lost = true;
                if !again || renewed || s.hello.is_none() {
                    return out;
                }
            }
            if conn.poisoned {
                // Not run: a new connection renews the session.
                return Err(UpstreamError::NotSent(POISONED.into()));
            }
        }
    }

    /// Say the accepted `initialize` again. The request that needed it was
    /// not sent, whatever goes wrong here. A server that now answers in
    /// another protocol version is not the one the agent agreed with. A
    /// connection that died meanwhile says nothing of the server: `NotSent`,
    /// so that the request goes on a new one instead of meeting this one for
    /// ever. That new one goes on from where this one stopped: a server that
    /// never ends its streams uses a connection up with each answer.
    async fn renew(
        &self,
        conn: &mut Connection,
        bearer: Option<&str>,
        identity: Option<&ForwardedIdentity>,
        hello: &Value,
        version: &Value,
        limit: Limit,
    ) -> Result<(), UpstreamError> {
        let failed = |why: String| {
            UpstreamError::Unavailable(format!(
                "the MCP server forgot this session and opened no other: {why}"
            ))
        };
        let broken = |e: UpstreamError| {
            if e.is_dead() {
                UpstreamError::NotSent(e.to_string())
            } else {
                failed(e.to_string())
            }
        };
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        loop {
            let greeted = self.session().note_owed;
            if !greeted {
                match self.send(conn, bearer, identity, hello, limit).await {
                    Ok((200..300, a))
                        if a["result"].is_object()
                            && a["result"]["protocolVersion"] == *version => {}
                    Ok((status, _)) => {
                        return Err(failed(format!("HTTP {status}, `initialize` refused")));
                    }
                    Err(e) => return Err(broken(e)),
                }
                self.session().note_owed = true;
            }
            let said = self.send(conn, bearer, identity, &note, limit).await;
            match said {
                Ok((200..300, _)) => break,
                // Greeted on this very connection: the call will tell.
                Ok(_) if !greeted => break,
                Err(e) if e.is_dead() => return Err(broken(e)),
                _ => {}
            }
            // The session greeted before is gone too: from the start.
            self.session().note_owed = false;
            if conn.poisoned {
                return Err(UpstreamError::NotSent(POISONED.into()));
            }
            if let (Err(e), false) = (said, greeted) {
                return Err(broken(e));
            }
        }
        let mut s = self.session();
        (s.lost, s.renewed, s.note_owed) = (false, true, false);
        Ok(())
    }

    /// One request and its answer, on a connection this visit holds.
    async fn send(
        &self,
        conn: &mut Connection,
        bearer: Option<&str>,
        identity: Option<&ForwardedIdentity>,
        body: &Value,
        limit: Limit,
    ) -> Result<(u16, Value), UpstreamError> {
        let req = self.request(bearer, identity, body)?;
        // A notification is answered by a bare status, whatever `id` the
        // agent put on it; a request must get its own response.
        let notification = body
            .get("method")
            .and_then(Value::as_str)
            .is_some_and(|m| m.starts_with("notifications/"));
        let id = body.get("id").filter(|_| !notification);
        let opens = body["method"] == "initialize";
        self.exchange(conn, req, id, opens, limit).await
    }

    fn request(
        &self,
        bearer: Option<&str>,
        identity: Option<&ForwardedIdentity>,
        body: &Value,
    ) -> Result<Request<Full<Bytes>>, UpstreamError> {
        let mut req = Request::new(Full::new(Bytes::from(body.to_string())));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = Uri::from_static("/mcp");
        let h = req.headers_mut();
        h.insert(HOST, self.authority.clone());
        h.insert(CONTENT_TYPE, JSON);
        h.insert(ACCEPT, ACCEPT_MCP);
        // An `initialize` opens a session: it names none.
        if body["method"] != "initialize"
            && let Some(sid) = self.session_id()
        {
            h.insert(MCP_SESSION_ID, sid);
        }
        if let Some(token) = bearer {
            let mut v = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
                UpstreamError::Protocol("upstream bearer contains forbidden header bytes".into())
            })?;
            v.set_sensitive(true);
            h.insert(AUTHORIZATION, v);
        }
        if let Some(who) = identity {
            h.insert(VAUBAN_USER_ID, who.user_id.clone());
            h.insert(VAUBAN_USER_NAME, who.user_name.clone());
            h.insert(VAUBAN_SESSION_ID, who.session_id.clone());
            if let Some(signer) = &who.signer {
                // Not signed, not sent: no request leaves without the proof
                // of who calls.
                let token = signer.token(unix_now()).map_err(|e| {
                    UpstreamError::Protocol(format!("the identity cannot be signed: {e}"))
                })?;
                // base64url and dots only: always a valid header value.
                let mut v = HeaderValue::from_str(&token).map_err(|_| {
                    UpstreamError::Protocol("signed identity is not a header value".into())
                })?;
                v.set_sensitive(true);
                h.insert(VAUBAN_IDENTITY, v);
            }
        }
        Ok(req)
    }

    /// Write `req` and read its answer by `limit`. Past it before a byte was
    /// written, the request was not sent (`Busy`); after, it may have run
    /// (`Timeout`) and the connection is closed. An answer read in time is
    /// given even when the end of its stream comes later.
    async fn exchange(
        &self,
        conn: &mut Connection,
        req: Request<Full<Bytes>>,
        id: Option<&Value>,
        opens: bool,
        limit: Limit,
    ) -> Result<(u16, Value), UpstreamError> {
        match tokio::time::timeout_at(limit.at, conn.sender.ready()).await {
            Ok(ready) => ready.map_err(|e| UpstreamError::NotSent(e.to_string()))?,
            Err(_) => return Err(UpstreamError::Busy(limit.whole)),
        }
        if tokio::time::Instant::now() >= limit.at {
            return Err(UpstreamError::Busy(limit.whole));
        }
        conn.midway = true;
        let answered = self.answer_of(&mut conn.sender, req, id, opens);
        let answer = match tokio::time::timeout_at(limit.at, answered).await {
            Ok(answer) => answer,
            Err(_) => Err(UpstreamError::Timeout(limit.whole)),
        };
        let mut answer = match answer {
            Ok(answer) => answer,
            Err(e) => {
                conn.poison();
                return Err(e);
            }
        };
        if let Some(mut rest) = answer.rest.take()
            && !body_is_over(&mut rest).await
        {
            conn.poison();
        }
        conn.midway = false;
        if answer.is_sse && announces_list_changed(&answer.bytes) {
            self.list_changed
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        decode(answer.status, answer.is_sse, &answer.bytes, id)
    }

    /// Send `req` and read until its answer.
    async fn answer_of(
        &self,
        sender: &mut http1::SendRequest<Full<Bytes>>,
        req: Request<Full<Bytes>>,
        id: Option<&Value>,
        opens: bool,
    ) -> Result<Answer, UpstreamError> {
        let resp = match sender.try_send_request(req).await {
            Ok(resp) => resp,
            Err(mut e) => {
                let kind: fn(String) -> UpstreamError = if e.take_message().is_some() {
                    UpstreamError::NotSent
                } else {
                    UpstreamError::Lost
                };
                return Err(kind(e.into_error().to_string()));
            }
        };
        let status = resp.status().as_u16();
        match resp.headers().get(MCP_SESSION_ID) {
            Some(sid) => self.session().id = Some(sid.clone()),
            // A new session without an id: the old one is over.
            None if opens && resp.status().is_success() => self.session().id = None,
            None => {}
        }
        let is_sse = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim_start().starts_with("text/event-stream"));
        if status == 404 && !opens && self.session_id().is_some() {
            // Whatever becomes of its body, one that never ends included: the
            // session is renewed before the next request. Taken back when the
            // body is the result of the request ([`Self::in_session`]).
            self.session().lost = true;
        }
        let (bytes, rest) = read_body(resp.into_body(), is_sse, id, status == 404).await?;
        Ok(Answer {
            status,
            is_sse,
            bytes,
            rest,
        })
    }
}

/// What one request read back.
struct Answer {
    status: u16,
    is_sse: bool,
    bytes: Vec<u8>,
    /// The stream the answer was found in, not over yet.
    rest: Option<Incoming>,
}

/// Reads at most [`MAX_UPSTREAM_BODY_BYTES`]; an SSE stream stops at the
/// JSON-RPC response matching `id` (the server may keep the stream open)
/// (under a 404, also at the word that the session is unknown)
/// and is given back: the connection serves no other request unless that
/// stream ends ([`body_is_over`]). `None` when the body ended, whether by
/// its length, by its final chunk, or by the peer closing.
async fn read_body(
    mut body: Incoming,
    is_sse: bool,
    id: Option<&Value>,
    not_found: bool,
) -> Result<(Vec<u8>, Option<Incoming>), UpstreamError> {
    let mut buf = Vec::new();
    let mut events = SseCursor::default();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| UpstreamError::Lost(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if buf.len() + data.len() > MAX_UPSTREAM_BODY_BYTES {
                return Err(UpstreamError::Protocol(TOO_LONG.into()));
            }
            buf.extend_from_slice(&data);
            // Each event is parsed once, when its blank line arrives: a
            // server trickling bytes cannot make Vauban re-read the body.
            if is_sse {
                for m in events.advance(&buf)? {
                    if answers(&m, id) || not_found && says_session_unknown(&m, id) {
                        return Ok((buf, Some(body)));
                    }
                    if let Some(question) = asks_client(&m) {
                        return Err(UpstreamError::AskedClient(question));
                    }
                }
            }
        }
    }
    Ok((buf, None))
}

/// What a server's request asks of the client, in words; `None` for an
/// answer, a notification or a `ping`, which the server may do without.
fn asks_client(m: &Value) -> Option<&'static str> {
    if m.get("id").is_none_or(Value::is_null) {
        return None;
    }
    Some(match m.get("method")?.as_str()? {
        "ping" => return None,
        "elicitation/create" => "a question for its user (elicitation/create)",
        "sampling/createMessage" => "for its model (sampling/createMessage)",
        "roots/list" => "for its folders (roots/list)",
        _ => "something Vauban does not relay",
    })
}

/// How long the end of an SSE stream may follow its answer. Servers built
/// on the official SDKs end it in a packet of its own, a moment later: a
/// connection given up for that would cost one re-broker a call.
const STREAM_END_WITHIN: Duration = Duration::from_millis(250);

/// Whether `body` has nothing more to give: a sized body read to its last
/// byte, or a chunked one whose final chunk comes within
/// [`STREAM_END_WITHIN`].
async fn body_is_over(body: &mut Incoming) -> bool {
    let until = tokio::time::Instant::now() + STREAM_END_WITHIN;
    loop {
        if body.is_end_stream() {
            return true;
        }
        match tokio::time::timeout_at(until, body.frame()).await {
            // The body ended.
            Ok(None) => return true,
            // Trailers: the end follows, look again.
            Ok(Some(Ok(frame))) if !frame.is_data() => {}
            // More data, an error, or nothing yet: not over.
            Ok(Some(_)) | Err(_) => return false,
        }
    }
}

/// `data.detail` of an answer over [`MAX_PARSED_BYTES`].
const TOO_MANY_VALUES: &str = "upstream answer holds too many JSON values";
/// `data.detail` of an answer over [`MAX_UPSTREAM_BODY_BYTES`] (frozen).
const TOO_LONG: &str =
    "the answer is over 1 MiB, the most Vauban reads; the request ran, ask for less";

/// An answer Vauban writes no longer than the server did, or refuses: a
/// number such as `1e15` takes four bytes to read and eighteen to write.
fn writable(v: Value) -> Result<Value, UpstreamError> {
    if crate::server_compare::json_bytes(&v) > MAX_UPSTREAM_BODY_BYTES {
        return Err(UpstreamError::Protocol(TOO_LONG.into()));
    }
    Ok(v)
}

fn decode(
    status: u16,
    is_sse: bool,
    bytes: &[u8],
    id: Option<&Value>,
) -> Result<(u16, Value), UpstreamError> {
    if id.is_none() && (200..300).contains(&status) {
        // A notification is answered by a bare status: some servers write a
        // word beside it, or an empty stream, which refuses nothing.
        return Ok((status, Value::Null));
    }
    if is_sse {
        let messages = sse_messages(bytes)?;
        // Nothing in the stream may speak of the request itself.
        let own = |m: &Value| m.get("id").zip(id).is_some_and(|(a, b)| same_id(a, b));
        let unknown =
            messages.iter().any(|m| says_session_unknown(m, id)) && !messages.iter().any(own);
        let Some(answer) = pick_response(messages, id) else {
            return Err(match status {
                404 if unknown => UpstreamError::SessionUnknown,
                404 => UpstreamError::Http { status },
                _ => UpstreamError::Protocol("SSE stream ended without a JSON-RPC response".into()),
            });
        };
        return Ok((status, writable(only_the_answer(answer, id))?));
    }
    if ParsedSize::of(bytes) > MAX_PARSED_BYTES {
        return Err(UpstreamError::Protocol(TOO_MANY_VALUES.into()));
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        // A request with an id must get its response, never an empty success.
        return match id {
            None => Ok((status, Value::Null)),
            Some(_) if !(200..300).contains(&status) => Err(UpstreamError::Http { status }),
            Some(_) => Err(UpstreamError::Protocol(
                "upstream answered a request with an empty body".into(),
            )),
        };
    }
    match serde_json::from_slice::<Value>(bytes) {
        // A request with an id gets exactly its own response object: an
        // array, a scalar, or the response to another request is refused,
        // so no answer bypasses the tools/list and initialize filters.
        Ok(v) if id.is_some() && !answers(&v, id) => {
            if status == 404 && says_session_unknown(&v, id) {
                return Err(UpstreamError::SessionUnknown);
            }
            if !(200..300).contains(&status) {
                return Err(UpstreamError::Http { status });
            }
            Err(UpstreamError::Protocol(
                "upstream answer is not the JSON-RPC response to this request".into(),
            ))
        }
        Ok(v) => Ok((status, writable(only_the_answer(v, id))?)),
        Err(_) if !(200..300).contains(&status) => Err(UpstreamError::Http { status }),
        Err(e) => Err(UpstreamError::Protocol(format!("upstream JSON body: {e}"))),
    }
}

/// [`decode`] of a plain JSON body, for the pyramid's property tests.
#[cfg(test)]
pub(crate) fn decode_for_tests(
    status: u16,
    bytes: &[u8],
    id: Option<&Value>,
) -> Result<(u16, Value), UpstreamError> {
    decode(status, false, bytes, id)
}

/// `m` is the JSON-RPC response object to the request `id`: an object with
/// that `id` and either a `result` object or an `error` object. With both,
/// the agent and the recording could each believe another one; a result of
/// `null` or of plain text is no MCP result. Without an id, any value.
fn answers(m: &Value, id: Option<&Value>) -> bool {
    match id {
        Some(id) => {
            m.is_object()
                && m.get("id") == Some(id)
                && match (set(m, "result"), set(m, "error")) {
                    (Some(only), None) | (None, Some(only)) => only.is_object(),
                    _ => false,
                }
        }
        None => true,
    }
}

/// `m[key]`; a key set to `null` counts as left out, as some servers write
/// `"error": null` next to a result.
fn set<'a>(m: &'a Value, key: &str) -> Option<&'a Value> {
    m.get(key).filter(|v| !v.is_null())
}

/// Where the next unparsed SSE event starts in the body read so far.
#[derive(Default)]
struct SseCursor {
    /// Start of the first event not parsed yet.
    start: usize,
    /// Bytes before this offset hold no event end (resume the search here).
    searched: usize,
    /// Memory the events read so far took once parsed.
    memory: usize,
}

impl SseCursor {
    /// JSON payloads of the events completed since the last call. An error
    /// once the stream holds more values than Vauban parses.
    fn advance(&mut self, buf: &[u8]) -> Result<Vec<Value>, UpstreamError> {
        let mut out = Vec::new();
        let mut from = self.searched.max(self.start);
        while let Some((end, sep)) = blank_line(buf, from) {
            out.extend(events_of(&buf[self.start..end], &mut self.memory)?);
            self.start = end + sep;
            from = self.start;
        }
        // The blank line may straddle the next frame: back up two bytes.
        self.searched = buf.len().saturating_sub(2).max(self.start);
        Ok(out)
    }
}

/// First event terminator (`\n\n` or `\n\r\n`) at or after `from`:
/// `(index of the first newline, length of the terminator after it)`.
fn blank_line(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < buf.len() {
        if buf[i] == b'\n' {
            if buf.get(i + 1) == Some(&b'\n') {
                return Some((i, 2));
            }
            if buf.get(i + 1) == Some(&b'\r') && buf.get(i + 2) == Some(&b'\n') {
                return Some((i, 3));
            }
        }
        i += 1;
    }
    None
}

/// JSON payloads of the SSE events in `buf` (the trailing one may lack its
/// blank line: the stream ended).
fn sse_messages(buf: &[u8]) -> Result<Vec<Value>, UpstreamError> {
    events_of(buf, &mut 0)
}

/// [`sse_messages`], refused once the events of the stream take more than
/// [`MAX_PARSED_BYTES`] together: a heavy answer says why it is refused,
/// and is not waited for as if it had not come.
fn events_of(buf: &[u8], memory: &mut usize) -> Result<Vec<Value>, UpstreamError> {
    let text = String::from_utf8_lossy(buf).replace("\r\n", "\n");
    let mut out = Vec::new();
    for event in text.split("\n\n") {
        let data: Vec<&str> = event
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(|d| d.strip_prefix(' ').unwrap_or(d))
            .collect();
        let data = data.join("\n");
        *memory = memory.saturating_add(ParsedSize::of(data.as_bytes()));
        if *memory > MAX_PARSED_BYTES {
            return Err(UpstreamError::Protocol(TOO_MANY_VALUES.into()));
        }
        out.extend(serde_json::from_str(&data).ok());
    }
    Ok(out)
}

/// An SSE body carries the server's `notifications/tools/list_changed`.
fn announces_list_changed(buf: &[u8]) -> bool {
    sse_messages(buf)
        .unwrap_or_default()
        .iter()
        .any(|m| m.get("method").and_then(Value::as_str) == Some(LIST_CHANGED))
}

/// The MCP notification a server sends when its tool list changed.
pub const LIST_CHANGED: &str = "notifications/tools/list_changed";

/// The answer rebuilt from what Vauban read of it: `jsonrpc`, `id`, and
/// `result` or `error` (`code`, `message`, `data`). Another key (`method`,
/// `Error`) would let the server put a request, or a second answer in another
/// spelling, in what the agent reads. The answer to a notification is a bare
/// status: nothing of it is kept.
fn only_the_answer(mut answer: Value, id: Option<&Value>) -> Value {
    let Some(id) = id else {
        return Value::Null;
    };
    let mut out = json!({ "jsonrpc": "2.0", "id": id });
    for half in ["result", "error"] {
        let Some(mut said) = answer
            .get_mut(half)
            .map(Value::take)
            .filter(|v| !v.is_null())
        else {
            continue;
        };
        if half == "error"
            && let Some(error) = said.as_object_mut()
        {
            error.retain(|k, _| matches!(k.as_str(), "code" | "message" | "data"));
        }
        out[half] = said;
    }
    out
}

fn pick_response(messages: Vec<Value>, id: Option<&Value>) -> Option<Value> {
    messages.into_iter().find(|m| answers(m, id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    impl Upstream {
        /// Hold the connection as a request in flight does: requests
        /// posted meanwhile wait their turn until the guard is dropped.
        pub(crate) async fn hold_turn(&self) -> impl Send + '_ {
            self.conn.lock().await
        }
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// One-shot plaintext HTTP peer: reads one request, writes `raw`, then
    /// keeps the socket open for `linger`.
    async fn raw_peer(raw: Vec<u8>, linger: Duration) -> tokio::net::TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16 * 1024];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(&raw).await;
            tokio::time::sleep(linger).await;
        });
        tokio::net::TcpStream::connect(addr).await.unwrap()
    }

    async fn upstream(raw: &str) -> Upstream {
        let tcp = raw_peer(raw.as_bytes().to_vec(), Duration::from_millis(200)).await;
        Upstream::handshake(tcp, "127.0.0.1:1").await.unwrap()
    }

    fn rpc(id: u64) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"})
    }

    /// The size counted while a value is written is the size counted on its
    /// text, and flushing the counter changes nothing.
    #[test]
    fn a_value_counts_as_its_text_does() {
        use std::io::Write;
        let v = json!({"a": [1, {"b": "x,{[\"\\"}], "c": null});
        let text = v.to_string();
        let mut size = ParsedSize::default();
        size.write_all(text.as_bytes()).unwrap();
        size.flush().unwrap();
        assert_eq!(size.bytes, ParsedSize::of(text.as_bytes()));
        assert_eq!(size.bytes, value_memory(&v));
        assert!(size.bytes > text.len());
    }

    /// A hostile server cannot stop the proxy with a nested answer, sent
    /// as JSON or as an SSE event: a stack overflow would abort this test
    /// process.
    #[test]
    fn attack_a_nested_answer_is_an_error_not_a_crash() {
        let nested = crate::test_support::nested_raw_values(100);
        let answer = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{nested}}}");
        let sse = format!("data: {answer}\n\n");
        let id = json!(1);
        for (is_sse, body) in [(false, answer), (true, sse)] {
            let out = decode(200, is_sse, body.as_bytes(), Some(&id));
            assert!(
                matches!(out, Err(UpstreamError::Protocol(_))),
                "{is_sse}: {out:?}"
            );
        }
    }

    /// Audit: 1 MiB of small JSON objects took about 100 MiB of memory.
    #[test]
    fn attack_an_answer_of_a_million_tiny_values_is_not_parsed() {
        let id = json!(1);
        let answer = |unit: &str, bytes: usize| {
            let filler = unit.repeat(bytes / unit.len());
            format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"rows":[{filler}0]}}}}"#)
        };
        let whole = MAX_UPSTREAM_BODY_BYTES - 100;
        for unit in [r#"{"":0},"#, "{},", "[],"] {
            let body = answer(unit, whole);
            for (is_sse, body) in [(false, body.clone()), (true, format!("data: {body}\n\n"))] {
                let out = decode(200, is_sse, body.as_bytes(), Some(&id));
                assert!(
                    matches!(out, Err(UpstreamError::Protocol(_))),
                    "{unit} {is_sse}"
                );
            }
        }
        // What a real server sends still goes: long text, numbers, rows,
        // and the same characters inside a string.
        let quoted = format!(r#""{}","#, r#"{\"\":0},"#.repeat(100));
        for (unit, bytes) in [
            (r#""a line of text","#, whole),
            ("10,", whole),
            (quoted.as_str(), whole),
            (r#"{"id":1,"name":"a row of a table"},"#, whole),
        ] {
            let body = answer(unit, bytes);
            assert!(
                decode(200, false, body.as_bytes(), Some(&id)).is_ok(),
                "{unit}"
            );
        }
    }

    /// `1e15` is read in four bytes and written in eighteen: an answer
    /// under the limit when read must not go out several times over it.
    #[test]
    fn attack_an_answer_that_grows_when_written_is_refused() {
        let id = json!(1);
        let answer = |n: usize| {
            let rows = "1e15,".repeat(n);
            format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"rows":[{rows}0]}}}}"#)
        };
        let (small, grows) = (answer(1_000), answer(100_000));
        assert!(grows.len() < MAX_UPSTREAM_BODY_BYTES);
        for (body, passes) in [(small, true), (grows, false)] {
            for (is_sse, body) in [(false, body.clone()), (true, format!("data: {body}\n\n"))] {
                let out = decode(200, is_sse, body.as_bytes(), Some(&id));
                match out {
                    Ok(_) => assert!(passes, "{is_sse}"),
                    Err(e) => assert_eq!(
                        (e, passes),
                        (UpstreamError::Protocol(TOO_LONG.into()), false)
                    ),
                }
            }
        }
    }

    /// A request whose time is over is not written: it says it did not run,
    /// and the connection serves the next one.
    #[tokio::test]
    async fn limit_a_request_out_of_time_is_never_written() {
        let body = r#"{"jsonrpc":"2.0","id":2,"result":{}}"#;
        let up = upstream(&format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
        .await;
        let late = up.post(None, &rpc(1), Duration::ZERO).await.unwrap_err();
        assert_eq!(late, UpstreamError::Busy(Duration::ZERO));
        assert!(late.never_sent());
        // The one-shot server answers its first request, with the id 2.
        let (_, next) = up.post(None, &rpc(2), DEFAULT_TIMEOUT).await.unwrap();
        assert_eq!(next["id"], 2);
    }

    #[test]
    fn timeouts_and_authority() {
        let t = Timeouts::default();
        assert_eq!(t.for_method("tools/call"), TOOLS_CALL_TIMEOUT);
        assert_eq!(t.for_method("tools/list"), DEFAULT_TIMEOUT);
        assert_eq!(upstream_authority(" mcp.lan ", 443), "mcp.lan:443");
        assert_eq!(upstream_authority("::1", 9), "[::1]:9");
        assert_eq!(upstream_authority("[::1]", 9), "[::1]:9");
    }

    #[test]
    fn error_classification() {
        let all = [
            UpstreamError::Timeout(Duration::from_secs(60)),
            UpstreamError::NotSent("x".into()),
            UpstreamError::Lost("x".into()),
            UpstreamError::Http { status: 502 },
            UpstreamError::Protocol("x".into()),
            UpstreamError::Unavailable("x".into()),
            UpstreamError::Busy(Duration::from_secs(60)),
        ];
        let codes: Vec<_> = all.iter().map(UpstreamError::reason_code).collect();
        assert_eq!(
            codes,
            [
                "upstream_timeout",
                "upstream_unavailable",
                "upstream_unavailable",
                "upstream_http_error",
                "upstream_protocol_error",
                "upstream_unavailable",
                "upstream_busy"
            ]
        );
        let safe: Vec<_> = all.iter().map(UpstreamError::retry_safe).collect();
        assert_eq!(safe, [false, true, false, false, false, false, false]);
        let dead: Vec<_> = all.iter().map(UpstreamError::is_dead).collect();
        assert_eq!(dead, [false, true, true, false, false, false, false]);
        let unsent: Vec<_> = all.iter().map(UpstreamError::never_sent).collect();
        assert_eq!(
            unsent,
            [false, true, false, false, false, true, true],
            "only these may give a sealed step back"
        );
        assert_eq!(
            all[6].to_string(),
            "upstream connection busy for 60s; request not sent"
        );
        assert_eq!(
            all[0].to_string(),
            "the MCP server did not answer within 60 s; the request may have run, check before sending it again"
        );
        assert_eq!(
            UpstreamError::Lost("eof".into()).to_string(),
            "the connection to the MCP server was lost after the request was sent; it may have run, check before sending it again: eof"
        );
    }

    #[tokio::test]
    async fn debug_hides_connection() {
        let up = upstream("HTTP/1.1 200 OK\r\n\r\n").await;
        assert_eq!(format!("{up:?}"), "Upstream(..)");
    }

    #[tokio::test]
    async fn content_length_json() {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
        let up = upstream(&format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
        .await;
        let (status, v) = up
            .post(Some("tok"), &rpc(1), DEFAULT_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(v["result"]["ok"], true);
    }

    #[tokio::test]
    async fn chunked_json() {
        let up = upstream(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n\
             10\r\n{\"jsonrpc\":\"2.0\"\r\n19\r\n,\"id\":1,\"result\":{\"n\":7}}\r\n0\r\n\r\n",
        )
        .await;
        let (_, v) = up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap();
        assert_eq!(v["result"]["n"], 7);
    }

    #[tokio::test]
    async fn sse_picks_matching_response_and_stops_on_open_stream() {
        let tcp = raw_peer(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n\
              event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n\
              data: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"x\":1}}\n\n"
                .to_vec(),
            Duration::from_secs(30),
        )
        .await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        let (status, v) = up
            .post(None, &rpc(3), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!((status, &v["result"]["x"]), (200, &json!(1)));
    }

    #[tokio::test]
    async fn chunked_trailers_are_skipped() {
        let up = upstream(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n\
             14\r\n{\"id\":1,\"result\":{}}\r\n0\r\nX-T: 1\r\n\r\n",
        )
        .await;
        let (_, v) = up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap();
        assert_eq!(v["id"], 1);
    }

    #[tokio::test]
    async fn an_sse_answer_announcing_a_list_change_raises_the_flag_once() {
        let tcp = raw_peer(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n\
              data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n\
              data: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{}}\n\n"
                .to_vec(),
            Duration::from_millis(200),
        )
        .await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        assert!(!up.take_list_changed());
        up.post(None, &rpc(3), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(up.take_list_changed());
        assert!(!up.take_list_changed(), "taken once");
        assert!(!announces_list_changed(
            b"data: {\"method\":\"notifications/progress\"}\n\n"
        ));
    }

    #[test]
    fn sse_parsing_rules() {
        let stream = b"event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"n\"}\r\n\r\n\
                       data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":3,\"result\":{\"n\":1}}\n\n\
                       data: not-json\n\ndata: {\"id\":4,\"result\":2}";
        let complete = SseCursor::default().advance(stream).unwrap();
        assert_eq!(
            complete.len(),
            2,
            "the trailing event has no blank line yet"
        );
        assert_eq!(complete[1]["result"]["n"], 1);
        assert_eq!(
            sse_messages(stream).unwrap().len(),
            3,
            "at the end of the stream it counts"
        );
        let id3 = json!(3);
        assert_eq!(
            pick_response(complete.clone(), Some(&id3)).unwrap()["result"]["n"],
            1
        );
        assert!(pick_response(complete.clone(), Some(&json!(9))).is_none());
        assert_eq!(pick_response(complete, None).unwrap()["method"], "n");
        let error_reply = vec![json!({"id": 3, "error": {"code": 1}})];
        assert!(pick_response(error_reply, Some(&id3)).is_some());
        assert!(pick_response(vec![json!({"id": 3})], Some(&id3)).is_none());
    }

    /// Events are parsed once, as their blank line arrives, whatever the
    /// frame boundaries: byte by byte gives the same events as all at once.
    #[test]
    fn sse_events_are_parsed_once_across_frames() {
        let stream: &[u8] = b"data: {\"id\":1,\"result\":\"a\"}\r\n\r\ndata: {\"id\":2,\"result\":\"b\"}\n\ndata: x";
        let mut c = SseCursor::default();
        let mut got = Vec::new();
        for n in 1..=stream.len() {
            got.extend(c.advance(&stream[..n]).unwrap());
        }
        assert_eq!(got, SseCursor::default().advance(stream).unwrap());
        assert_eq!(got.len(), 2);
        assert!(c.searched <= stream.len() && c.start <= stream.len());
    }

    /// A request with an id gets its own response object, or an error.
    #[test]
    fn decode_refuses_an_answer_to_another_request() {
        let id = json!(7);
        for body in [
            &br#"[{"jsonrpc":"2.0","id":7,"result":{}}]"#[..],
            br#""just a string""#,
            br#"{"jsonrpc":"2.0","id":8,"result":{}}"#,
            br#"{"jsonrpc":"2.0","id":7}"#,
        ] {
            assert!(
                matches!(
                    decode(200, false, body, Some(&id)),
                    Err(UpstreamError::Protocol(_))
                ),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        assert!(matches!(
            decode(500, false, br#"[1]"#, Some(&id)),
            Err(UpstreamError::Http { status: 500 })
        ));
        let ok = decode(
            200,
            false,
            br#"{"jsonrpc":"2.0","id":7,"error":{"code":1}}"#,
            Some(&id),
        );
        assert!(ok.is_ok());
        assert!(
            decode(200, false, br#"[1]"#, None).is_ok(),
            "no id, no constraint"
        );
    }

    #[test]
    fn decode_rules() {
        assert_eq!(
            decode(202, false, b" \n", None).unwrap(),
            (202, Value::Null)
        );
        // A request with an id gets its response: an empty body is none.
        assert!(matches!(
            decode(200, false, b"", Some(&json!(3))).unwrap_err(),
            UpstreamError::Protocol(m) if m.contains("empty")
        ));
        assert_eq!(
            decode(503, false, b" ", Some(&json!(3))).unwrap_err(),
            UpstreamError::Http { status: 503 }
        );

        assert_eq!(
            decode(401, false, b"denied", None).unwrap_err(),
            UpstreamError::Http { status: 401 }
        );
        // The status is the whole answer to a notification.
        for (is_sse, body) in [
            (false, &b"Accepted"[..]),
            (true, b""),
            (true, b"data: x\n\n"),
        ] {
            assert_eq!(decode(202, is_sse, body, None).unwrap(), (202, Value::Null));
        }
        assert!(matches!(
            decode(200, false, b"denied", Some(&json!(3))).unwrap_err(),
            UpstreamError::Protocol(m) if m.starts_with("upstream JSON body")
        ));
        assert_eq!(decode(400, false, b"{\"e\":1}", None).unwrap().0, 400);
        assert!(matches!(
            decode(200, true, b"data: nope\n\n", Some(&json!(1))).unwrap_err(),
            UpstreamError::Protocol(m) if m.contains("SSE")
        ));
        let (s, v) = decode(
            200,
            true,
            b"data: {\"id\":1,\"result\":{}}",
            Some(&json!(1)),
        )
        .unwrap();
        assert_eq!((s, &v["result"]), (200, &json!({})));
    }

    #[tokio::test]
    async fn session_id_is_captured_sent_and_carried() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = seen.clone();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            for i in 0..2 {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap();
                seen_srv
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
                let sid = if i == 0 {
                    "Mcp-Session-Id: abc\r\n"
                } else {
                    ""
                };
                let body = format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{}}}}"#, i + 1);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n{sid}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        assert!(up.session_id().is_none());
        up.post(Some("s3cret"), &rpc(1), DEFAULT_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(up.session_id().unwrap(), "abc");
        up.post(None, &rpc(2), DEFAULT_TIMEOUT).await.unwrap();
        let seen = seen.lock().unwrap().clone();
        assert!(seen[0].contains("authorization: bearer s3cret"));
        assert!(seen[0].contains("accept: application/json, text/event-stream"));
        assert!(seen[0].contains("host: h:1"));
        assert!(!seen[0].contains("mcp-session-id"));
        assert!(seen[1].contains("mcp-session-id: abc"));

        let other = upstream("HTTP/1.1 200 OK\r\n\r\n").await;
        let carried = other.with_session_id(Some(HeaderValue::from_static("abc")));
        assert_eq!(carried.session_id().unwrap(), "abc");
    }

    #[tokio::test]
    async fn bearer_with_crlf_is_refused_before_any_io() {
        let up = upstream("HTTP/1.1 200 OK\r\n\r\n").await;
        let err = up
            .post(Some("x\r\nX-Evil: 1"), &rpc(1), DEFAULT_TIMEOUT)
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Protocol(m) if m.contains("bearer")));
    }

    #[tokio::test]
    async fn forwarded_identity_is_sent_only_when_given() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = seen.clone();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            for i in 0..2 {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap();
                seen_srv
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
                let body = format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{}}}}"#, i + 1);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        let who = ForwardedIdentity::new("u-1", "alice", "s-1").unwrap();
        up.post_as(Some("s3cret"), Some(&who), &rpc(1), DEFAULT_TIMEOUT)
            .await
            .unwrap();
        up.post(Some("s3cret"), &rpc(2), DEFAULT_TIMEOUT)
            .await
            .unwrap();
        let seen = seen.lock().unwrap().clone();
        assert!(seen[0].contains("x-vauban-user-id: u-1\r\n"), "{}", seen[0]);
        assert!(seen[0].contains("x-vauban-user-name: alice\r\n"));
        assert!(seen[0].contains("x-vauban-session-id: s-1\r\n"));
        assert!(seen[0].contains("authorization: bearer s3cret"));
        assert!(seen[1].contains("authorization: bearer s3cret"));
        assert!(!seen[1].contains("x-vauban-"), "{}", seen[1]);
    }

    #[tokio::test]
    async fn a_signed_identity_rides_every_request_and_verifies() {
        use base64::Engine as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = seen.clone();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            for i in 0..2 {
                // About 5 kB of headers: they may come in several reads.
                let mut req = Vec::new();
                while !req.ends_with(b"}") {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap();
                    assert_ne!(n, 0, "the request was cut");
                    req.extend_from_slice(&buf[..n]);
                }
                let req = String::from_utf8_lossy(&req).to_string();
                seen_srv.lock().unwrap().push(req);
                let body = format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{}}}}"#, i + 1);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        let seed = base64::engine::general_purpose::STANDARD.encode([9u8; 64]);
        let signer =
            crate::identity_jwt::IdentitySigner::from_seed_b64(&seed, "u-1", "alice", "s-1", "a-1")
                .unwrap();
        let public = signer.public_key();
        let who = ForwardedIdentity::new("u-1", "alice", "s-1")
            .unwrap()
            .signed(signer);
        for id in 1..=2 {
            up.post_as(None, Some(&who), &rpc(id), DEFAULT_TIMEOUT)
                .await
                .unwrap();
        }
        let seen = seen.lock().unwrap().clone();
        let tokens: Vec<String> = seen
            .iter()
            .map(|req| {
                req.lines()
                    .find_map(|l| l.strip_prefix("x-vauban-identity: "))
                    .expect("signed identity on every request")
                    .trim()
                    .to_string()
            })
            .collect();
        assert_ne!(tokens[0], tokens[1], "a fresh token per request");
        for token in &tokens {
            let claims = crate::identity_jwt::verify(token, &public, "a-1", unix_now()).unwrap();
            assert_eq!((claims.sub.as_str(), claims.sid.as_str()), ("u-1", "s-1"));
        }
    }

    #[test]
    fn forwarded_identity_refuses_blank_and_unprintable_ids() {
        assert!(ForwardedIdentity::new("u", "first last", "s").is_ok());
        for (user_id, user_name, session_id, why) in [
            ("", "alice", "s", "user id is empty"),
            ("u", "  ", "s", "user name is empty"),
            ("u", "", "s", "user name is empty"),
            ("u", "alice", "", "session id is empty"),
            ("u\t1", "alice", "s", "user id cannot be sent in a header"),
            (
                "u",
                "alice",
                "s\u{e9}",
                "session id cannot be sent in a header",
            ),
        ] {
            assert_eq!(
                ForwardedIdentity::new(user_id, user_name, session_id).unwrap_err(),
                why
            );
        }
    }

    #[test]
    fn user_name_is_percent_encoded_and_never_refused_for_its_characters() {
        assert_eq!(encode_user_name("alice"), "alice");
        assert_eq!(encode_user_name("first last"), "first last");
        assert_eq!(encode_user_name("jos\u{e9}"), "jos%C3%A9");
        assert_eq!(encode_user_name("100%"), "100%25");
        assert_eq!(encode_user_name("a\r\nX-Evil: 1"), "a%0D%0AX-Evil: 1");
        let who = ForwardedIdentity::new("u", "jos\u{e9}", "s").unwrap();
        assert_eq!(who.user_name, "jos%C3%A9");
        assert!(ForwardedIdentity::new("u", "a\r\nX-Evil: 1", "s").is_ok());
    }

    #[tokio::test]
    async fn invalid_authority_is_refused() {
        let tcp = raw_peer(Vec::new(), Duration::ZERO).await;
        let err = Upstream::handshake(tcp, "bad\nhost").await.unwrap_err();
        assert!(matches!(err, UpstreamError::Protocol(_)));
    }

    #[tokio::test]
    async fn oversized_body_is_refused() {
        let big = MAX_UPSTREAM_BODY_BYTES + 1;
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {big}\r\n\r\n"
        )
        .into_bytes();
        raw.extend(std::iter::repeat_n(b' ', big));
        let tcp = raw_peer(raw, Duration::from_millis(500)).await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        let err = up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap_err();
        assert!(
            matches!(err, UpstreamError::Protocol(m) if m.contains("over 1 MiB, the most Vauban reads"))
        );
    }

    #[tokio::test]
    async fn timeout_poisons_connection() {
        let tcp = raw_peer(Vec::new(), Duration::from_secs(30)).await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        let t = Duration::from_millis(100);
        assert_eq!(
            up.post(None, &rpc(1), t).await.unwrap_err(),
            UpstreamError::Timeout(t)
        );
        let err = up.post(None, &rpc(2), t).await.unwrap_err();
        assert!(err.retry_safe(), "{err}");
    }

    #[tokio::test]
    async fn lock_wait_counts_against_deadline() {
        let tcp = raw_peer(Vec::new(), Duration::from_secs(30)).await;
        let up = std::sync::Arc::new(Upstream::handshake(tcp, "h:1").await.unwrap());
        let busy = up.clone();
        let holder =
            tokio::spawn(async move { busy.post(None, &rpc(1), Duration::from_secs(2)).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t = Duration::from_millis(100);
        let err = up.post(None, &rpc(2), t).await.unwrap_err();
        assert_eq!(
            err,
            UpstreamError::Busy(t),
            "waiting for the lock is not a send"
        );
        assert!(err.never_sent() && !err.retry_safe() && !err.is_dead());
        holder.abort();
    }

    #[tokio::test]
    async fn closed_peer_is_not_sent_or_lost() {
        let tcp = raw_peer(Vec::new(), Duration::ZERO).await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let err = up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap_err();
        assert!(err.is_dead(), "{err}");
        let again = up.post(None, &rpc(2), DEFAULT_TIMEOUT).await.unwrap_err();
        assert!(again.retry_safe(), "{again}");
    }

    /// A plaintext peer that answers the first request with `raw` and
    /// then keeps reading: it counts every request that reaches it.
    async fn counting_peer(
        raw: Vec<u8>,
    ) -> (
        tokio::net::TcpStream,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let seen = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = seen.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut answered = false;
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let requests = buf[..n]
                    .windows(b"POST /mcp".len())
                    .filter(|w| *w == b"POST /mcp")
                    .count();
                counter.fetch_add(requests, Ordering::SeqCst);
                if !answered {
                    answered = true;
                    let _ = s.write_all(&raw).await;
                }
            }
        });
        (tokio::net::TcpStream::connect(addr).await.unwrap(), seen)
    }

    /// One chunk of a chunked body.
    fn chunk(data: &str) -> String {
        format!("{:x}\r\n{data}\r\n", data.len())
    }

    const SSE_CHUNKED_HEAD: &str =
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";

    fn sse_event(id: u64) -> String {
        format!("data: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"x\":{id}}}}}\n\n")
    }

    /// The upstream answers in a chunked SSE stream and never ends it.
    /// The answer is returned, and the connection is not used again: a
    /// second request written into a stream that is still open would be
    /// read by the peer as part of it, or answered out of turn.
    #[tokio::test]
    async fn open_sse_reuse_is_rejected() {
        let raw = format!("{SSE_CHUNKED_HEAD}{}", chunk(&sse_event(1)));
        let (tcp, seen) = counting_peer(raw.into_bytes()).await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        let (status, v) = up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap();
        assert_eq!((status, &v["result"]["x"]), (200, &json!(1)));

        let err = up.post(None, &rpc(2), DEFAULT_TIMEOUT).await.unwrap_err();
        assert!(matches!(err, UpstreamError::NotSent(_)), "{err}");
        assert!(err.retry_safe());
        assert!(
            err.to_string()
                .contains("a new upstream connection is required"),
            "{err}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the second request never reached the open stream"
        );
    }

    /// An SSE stream closed by a final chunk carrying trailers is over:
    /// the trailers are skipped, the connection is not poisoned and the
    /// next request is sent on it.
    #[tokio::test]
    async fn sse_ended_by_trailers_keeps_the_connection() {
        let raw = format!(
            "{SSE_CHUNKED_HEAD}{}0\r\nX-T: 1\r\n\r\n",
            chunk(&sse_event(1))
        );
        let (tcp, seen) = counting_peer(raw.into_bytes()).await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        let (status, v) = up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap();
        assert_eq!((status, &v["result"]["x"]), (200, &json!(1)));
        // The peer answers once: the second request is written, then
        // waits for an answer that never comes.
        let second = up.post(None, &rpc(2), Duration::from_millis(300)).await;
        assert!(
            !matches!(second, Err(UpstreamError::NotSent(_))),
            "{second:?}"
        );
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Battle: several requests after an open SSE stream are all refused
    /// before anything is written.
    #[tokio::test]
    async fn battle_posts_after_open_sse_are_all_not_sent() {
        let raw = format!("{SSE_CHUNKED_HEAD}{}", chunk(&sse_event(1)));
        let (tcp, seen) = counting_peer(raw.into_bytes()).await;
        let up = std::sync::Arc::new(Upstream::handshake(tcp, "h:1").await.unwrap());
        up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap();

        let mut tasks = Vec::new();
        for n in 0..16u64 {
            let up = up.clone();
            tasks.push(tokio::spawn(async move {
                up.post(None, &rpc(10 + n), DEFAULT_TIMEOUT).await
            }));
        }
        for task in tasks {
            let err = task.await.unwrap().unwrap_err();
            assert!(matches!(err, UpstreamError::NotSent(_)), "{err}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// An SSE body that ends (final chunk) leaves the connection usable.
    #[tokio::test]
    async fn ended_sse_keeps_the_connection() {
        let first = format!("{SSE_CHUNKED_HEAD}{}0\r\n\r\n", chunk(&sse_event(1)));
        let second = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}";
        assert_eq!(second.split("\r\n\r\n").nth(1).unwrap().len(), 36);
        let (tcp, seen) = two_answer_peer(first.into_bytes(), second.as_bytes().to_vec()).await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap();
        let (status, v) = up.post(None, &rpc(2), DEFAULT_TIMEOUT).await.unwrap();
        assert_eq!((status, v["id"].clone()), (200, json!(2)));
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// An SSE body with a Content-Length, read to its last byte, leaves
    /// the connection usable too.
    #[tokio::test]
    async fn sized_sse_read_to_the_end_keeps_the_connection() {
        let event = sse_event(1);
        let first = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{event}",
            event.len()
        );
        let second = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}";
        let (tcp, seen) = two_answer_peer(first.into_bytes(), second.as_bytes().to_vec()).await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap();
        up.post(None, &rpc(2), DEFAULT_TIMEOUT).await.unwrap();
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A bounded JSON body leaves the connection usable, as before.
    #[tokio::test]
    async fn bounded_json_keeps_the_connection() {
        let answer = |id: u64| {
            let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{}}}}");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let (tcp, seen) = two_answer_peer(answer(1).into_bytes(), answer(2).into_bytes()).await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap();
        up.post(None, &rpc(2), DEFAULT_TIMEOUT).await.unwrap();
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A peer that answers the first request with `first` and the second
    /// with `second`, and counts the requests it reads.
    async fn two_answer_peer(
        first: Vec<u8>,
        second: Vec<u8>,
    ) -> (
        tokio::net::TcpStream,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let seen = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = seen.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut answers = vec![second, first];
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if buf[..n].windows(9).any(|w| w == b"POST /mcp") {
                    counter.fetch_add(1, Ordering::SeqCst);
                    if let Some(answer) = answers.pop() {
                        let _ = s.write_all(&answer).await;
                    }
                }
            }
        });
        (tokio::net::TcpStream::connect(addr).await.unwrap(), seen)
    }

    /// A peer that writes `raw` in pieces cut at `cuts`, then keeps the
    /// socket open, and counts the requests it reads.
    async fn sliced_peer(
        raw: Vec<u8>,
        cuts: Vec<usize>,
    ) -> (
        tokio::net::TcpStream,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let seen = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = seen.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut answered = false;
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if buf[..n].windows(9).any(|w| w == b"POST /mcp") {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                if !answered {
                    answered = true;
                    let mut from = 0;
                    for cut in cuts.iter().copied().chain([raw.len()]) {
                        let to = cut.clamp(from, raw.len());
                        if to > from {
                            let _ = s.write_all(&raw[from..to]).await;
                            let _ = s.flush().await;
                            tokio::task::yield_now().await;
                            from = to;
                        }
                    }
                }
            }
        });
        (tokio::net::TcpStream::connect(addr).await.unwrap(), seen)
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]

        /// However the bytes of an open chunked SSE stream are cut on
        /// the wire, and whatever precedes the answer in it, the post
        /// returns the answer and the connection is never used again.
        #[test]
        fn open_sse_in_any_slicing_is_answered_then_poisoned(
            cuts in proptest::collection::vec(0usize..400, 0..12),
            noise in 0usize..4,
            two_chunks in proptest::prelude::any::<bool>(),
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let mut events = String::new();
                for n in 0..noise {
                    events.push_str(&format!(
                        "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"n\":{n}}}}}\n\n"
                    ));
                }
                events.push_str(&sse_event(7));
                let body = if two_chunks {
                    let mid = events.len() / 2;
                    format!("{}{}", chunk(&events[..mid]), chunk(&events[mid..]))
                } else {
                    chunk(&events)
                };
                let raw = format!("{SSE_CHUNKED_HEAD}{body}").into_bytes();
                let mut cuts = cuts;
                cuts.sort_unstable();
                let (tcp, seen) = sliced_peer(raw, cuts).await;
                let up = Upstream::handshake(tcp, "h:1").await.unwrap();
                let (status, v) = up.post(None, &rpc(7), DEFAULT_TIMEOUT).await.unwrap();
                assert_eq!((status, &v["result"]["x"]), (200, &json!(7)));
                let err = up.post(None, &rpc(8), DEFAULT_TIMEOUT).await.unwrap_err();
                assert!(matches!(err, UpstreamError::NotSent(_)), "{err}");
                tokio::time::sleep(Duration::from_millis(20)).await;
                assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
            });
        }
    }

    proptest::proptest! {
        /// Property: only a request of the server that wants an answer is
        /// a question to the client; what it is called never comes out.
        #[test]
        fn prop_only_a_servers_request_is_a_question(
            method in "[a-z/<>]{1,24}", id in proptest::option::of(0u32..9), text in proptest::prelude::any::<bool>(),
        ) {
            let mut m = json!({"jsonrpc": "2.0"});
            if text { m["method"] = json!(method) } else { m["result"] = json!({}) }
            if let Some(id) = id { m["id"] = json!(id) }
            let asked = asks_client(&m);
            proptest::prop_assert_eq!(asked.is_some(), text && id.is_some() && method != "ping");
            proptest::prop_assert!(asked.is_none_or(|a| !a.contains('<')));
        }
    }

    #[test]
    fn a_ping_an_answer_and_a_notification_are_no_question() {
        for m in [
            json!({"id": 1, "method": "ping"}),
            json!({"id": 1, "result": {}}),
            json!({"id": null, "method": "roots/list"}),
            json!({"method": "notifications/progress"}),
            json!({"id": 1, "method": 5}),
        ] {
            assert_eq!(asks_client(&m), None, "{m}");
        }
    }

    /// The message of a poisoned connection names no cause that is not
    /// the cause: a timeout and an open SSE stream read the same.
    #[tokio::test]
    async fn timeout_and_open_sse_share_the_poisoned_message() {
        let tcp = raw_peer(Vec::new(), Duration::from_secs(30)).await;
        let up = Upstream::handshake(tcp, "h:1").await.unwrap();
        let t = Duration::from_millis(100);
        let _ = up.post(None, &rpc(1), t).await;
        let err = up.post(None, &rpc(2), t).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("a new upstream connection is required"),
            "{err}"
        );
        assert!(!err.to_string().contains("earlier timeout"), "{err}");
    }

    #[tokio::test]
    async fn truncated_body_is_lost() {
        let up = upstream(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"id\":1",
        )
        .await;
        let err = up.post(None, &rpc(1), DEFAULT_TIMEOUT).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Lost(_)), "{err}");
    }
}
