//! Inner TLS terminated in the leaf.
//!
//! `vauban-web` relays ciphertext bytes. The leaf holds the only copy of
//! the internal identity (provisioned by the supervisor) and speaks HTTP
//! to the same `/mcp` router used by the direct relay.

use crate::data_pipe::McpIngress;
use base64::Engine;
use shared::byte_queue;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::ServerConfig;
use tokio_rustls::rustls::version::TLS13;
use tower::ServiceExt;

/// Client bytes one tunnel may hold before the leaf reads them. A tunnel
/// past it is closed. A request of the largest size, in its TLS records and
/// whatever frames they come in, always fits.
pub const TUNNEL_INBOUND_BYTES: usize = 2 * crate::upstream_http::MAX_UPSTREAM_BODY_BYTES;

pub const TUNNEL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub const DEFAULT_TUNNEL_IDLE: Duration = Duration::from_secs(300);

/// Chunks of leaf bytes queued toward web for one tunnel. When full, the
/// HTTP writer waits: a client that stops reading slows its own tunnel.
pub const TUNNEL_OUTBOUND_QUEUE: usize = 32;

/// Longest wait for a request's headers once its first byte arrived.
pub const TUNNEL_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest wait for a request's body once its headers arrived. A body
/// that does not arrive in time is answered 408 and counts as a refusal:
/// a stalled request cannot hold a tunnel open.
pub const TUNNEL_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Requests answered without a valid ticket (401 for a bad or expired
/// ticket, 408 for a body that never arrived, and any other answer given
/// before the ticket was read: 400, 404, 405, 413, 415...) in a row after
/// which the tunnel closes: a client without a valid ticket cannot hold
/// one, however it fails. A verified request counts them from zero again,
/// so a long-lived agent is not closed by three slips hours apart.
pub const TUNNEL_UNAUTHORIZED_LIMIT: u32 = 3;

/// Why a tunnel closed after [`TUNNEL_UNAUTHORIZED_LIMIT`] refusals.
pub const TUNNEL_CLOSED_UNAUTHORIZED: &str = "unauthorized";
/// Why a tunnel closed: its client closed the connection.
pub const TUNNEL_CLOSED_DONE: &str = "done";
/// Why a tunnel closed: no request for its idle time.
pub const TUNNEL_CLOSED_IDLE: &str = "idle";
/// Why a tunnel closed: the headers of a request it began never came whole.
pub const TUNNEL_CLOSED_HEADERS: &str = "header_timeout";
/// Why a tunnel closed: it reached its longest life.
pub const TUNNEL_CLOSED_MAX_LIFE: &str = "max_life";

/// Longest a tunnel that ends waits for the answer it is writing. A tunnel at
/// the end of its life also waits for the request in flight, which has its
/// own time limit.
pub const TUNNEL_LAST_ANSWER: Duration = Duration::from_secs(10);
/// The same at the end of its life: a call may last a minute.
pub const TUNNEL_LAST_CALL: Duration = Duration::from_secs(90);

/// Longest life of one tunnel: the longest a visit may last.
pub const DEFAULT_TUNNEL_MAX_LIFE: Duration = Duration::from_secs(28_800);

#[derive(Debug, Clone, Copy)]
pub struct TunnelTimeouts {
    pub handshake: Duration,
    /// Without a completed request for this long, the tunnel ends.
    pub idle: Duration,
    /// Request headers must arrive within this.
    pub header_read: Duration,
    /// A request's body must arrive within this once its headers did.
    pub body_read: Duration,
    /// The tunnel ends after this, whatever its traffic.
    pub max_life: Duration,
}

impl Default for TunnelTimeouts {
    fn default() -> Self {
        Self {
            handshake: TUNNEL_HANDSHAKE_TIMEOUT,
            idle: DEFAULT_TUNNEL_IDLE,
            header_read: TUNNEL_HEADER_READ_TIMEOUT,
            body_read: TUNNEL_BODY_READ_TIMEOUT,
            max_life: DEFAULT_TUNNEL_MAX_LIFE,
        }
    }
}

/// Set by `/mcp` once a request's ticket verified. Only such a request
/// renews a tunnel's activity: one refused before its ticket was read
/// (bad JSON, wrong route, wrong method) keeps nothing alive.
#[derive(Clone, Default)]
pub struct TicketVerified(Arc<AtomicBool>);

impl TicketVerified {
    pub fn mark(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// What keeps a tunnel open: requests whose ticket verified. A request in
/// flight holds off the idle end (its body has [`TunnelTimeouts::body_read`]
/// to arrive); one that finishes with a verified ticket renews the
/// activity. A 401 (bad or expired ticket) or a 408 (stalled body) counts
/// towards [`TUNNEL_UNAUTHORIZED_LIMIT`] instead; any other request
/// refused before its ticket verified does neither. Raw bytes do not
/// count: one byte every few minutes cannot keep a tunnel alive.
#[derive(Clone)]
pub struct Activity(Arc<ActivityInner>);

struct ActivityInner {
    state: StdMutex<ActivityState>,
    refused: tokio::sync::Notify,
    /// A request begins.
    begins: tokio::sync::Notify,
}

struct ActivityState {
    last: Instant,
    in_flight: usize,
    unauthorized: u32,
    /// When the first byte of a request whose headers are not whole came.
    begun: Option<Instant>,
}

impl Activity {
    fn new() -> Self {
        Self(Arc::new(ActivityInner {
            state: StdMutex::new(ActivityState {
                last: Instant::now(),
                in_flight: 0,
                unauthorized: 0,
                begun: None,
            }),
            refused: tokio::sync::Notify::new(),
            begins: tokio::sync::Notify::new(),
        }))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, ActivityState> {
        self.0.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn touch(&self) {
        self.state().last = Instant::now();
    }

    #[cfg(test)]
    fn last(&self) -> Instant {
        self.state().last
    }

    /// Bytes came while no request was in flight: one begins.
    fn bytes(&self) {
        let mut state = self.state();
        if state.in_flight == 0 && state.begun.is_none() {
            state.begun = Some(Instant::now());
            drop(state);
            self.0.begins.notify_one();
        }
    }

    /// The headers of a request came whole.
    fn started(&self) {
        let mut state = self.state();
        state.in_flight += 1;
        state.begun = None;
    }

    /// Resolves once a request began `within` ago and its headers are still
    /// not whole. A tunnel on which nothing began waits for ever: silence
    /// is what [`Self::idle_for`] counts.
    async fn headers_stalled(&self, within: Duration) {
        loop {
            let begun = self.state().begun;
            match begun {
                None => self.0.begins.notified().await,
                Some(at) if Instant::now() >= at + within => return,
                Some(at) => tokio::time::sleep_until(at + within).await,
            }
        }
    }

    fn finished(&self, status: u16, verified: bool) {
        let mut state = self.state();
        state.in_flight = state.in_flight.saturating_sub(1);
        // A 401 is a refused ticket even if an earlier step marked it.
        if verified && status != 401 {
            // A verified request proves the agent behind the tunnel: the
            // refusals count again from zero (three in a row close it).
            state.last = Instant::now();
            state.unauthorized = 0;
            return;
        }
        state.unauthorized += 1;
        if state.unauthorized >= TUNNEL_UNAUTHORIZED_LIMIT {
            self.0.refused.notify_waiters();
        }
    }

    /// Resolves once [`TUNNEL_UNAUTHORIZED_LIMIT`] requests were refused.
    pub async fn refused_too_often(&self) {
        loop {
            let notified = self.0.refused.notified();
            if self.state().unauthorized >= TUNNEL_UNAUTHORIZED_LIMIT {
                return;
            }
            notified.await;
        }
    }

    /// Resolves once no request is in flight and none renewed the
    /// activity for `idle`.
    pub async fn idle_for(&self, idle: Duration) {
        loop {
            let (last, in_flight) = {
                let state = self.state();
                (state.last, state.in_flight)
            };
            if in_flight > 0 {
                tokio::time::sleep(idle.min(Duration::from_secs(1))).await;
                continue;
            }
            let deadline = last + idle;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

type PendingSend = Pin<Box<dyn std::future::Future<Output = bool> + Send>>;

/// Bytes the web process forwards for one tunnel, in both directions.
pub struct PipeStream {
    rx: byte_queue::Receiver,
    tx: mpsc::Sender<Vec<u8>>,
    /// A chunk accepted while the queue was full, still being queued:
    /// the next write waits for it.
    sending: Option<PendingSend>,
    buf: Vec<u8>,
    pos: usize,
    activity: Activity,
}

impl PipeStream {
    pub fn pair(inbound_bytes: usize) -> (Self, TunnelEnds) {
        let (in_tx, in_rx) = byte_queue::channel(inbound_bytes);
        let (out_tx, out_rx) = mpsc::channel(TUNNEL_OUTBOUND_QUEUE);
        (
            Self {
                rx: in_rx,
                tx: out_tx,
                sending: None,
                buf: Vec::new(),
                pos: 0,
                activity: Activity::new(),
            },
            TunnelEnds {
                inbound: in_tx,
                outbound: out_rx,
            },
        )
    }

    pub fn activity(&self) -> Activity {
        self.activity.clone()
    }
}

/// The data-pipe side of a [`PipeStream`].
pub struct TunnelEnds {
    pub inbound: byte_queue::Sender,
    pub outbound: mpsc::Receiver<Vec<u8>>,
}

impl PipeStream {
    /// Finish queuing the chunk accepted earlier. `Ready(false)`: closed.
    fn poll_sending(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        match self.sending.as_mut() {
            None => Poll::Ready(true),
            Some(fut) => match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(ok) => {
                    self.sending = None;
                    Poll::Ready(ok)
                }
            },
        }
    }
}

fn broken() -> io::Error {
    io::Error::new(ErrorKind::BrokenPipe, "tunnel closed")
}

impl AsyncRead for PipeStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.buf.len() {
            let n = (this.buf.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.buf[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.buf.len() {
                this.buf.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut this.rx).poll_recv(cx) {
            Poll::Ready(Some(bytes)) => {
                this.buf = bytes;
                this.pos = 0;
                Pin::new(this).poll_read(cx, buf)
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for PipeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_sending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(false) => return Poll::Ready(Err(broken())),
            Poll::Ready(true) => {}
        }
        match this.tx.try_send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(broken())),
            Err(mpsc::error::TrySendError::Full(chunk)) => {
                // Accept this chunk, then make the next write wait for room.
                let tx = this.tx.clone();
                this.sending = Some(Box::pin(async move { tx.send(chunk).await.is_ok() }));
                match this.poll_sending(cx) {
                    Poll::Ready(false) => Poll::Ready(Err(broken())),
                    _ => Poll::Ready(Ok(buf.len())),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().poll_sending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(true) => Poll::Ready(Ok(())),
            Poll::Ready(false) => Poll::Ready(Err(broken())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// A chunk accepted while the queue was full is still delivered when the
/// tunnel ends before there was room: it holds the end of an answer.
impl Drop for PipeStream {
    fn drop(&mut self) {
        if let Some(sending) = self.sending.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(sending);
        }
    }
}

/// The bytes of a tunnel once decrypted: tells its [`Activity`] when a
/// request begins.
struct Watched<S> {
    inner: S,
    activity: Activity,
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let read = Pin::new(&mut this.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.activity.bytes();
        }
        read
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

static IDENTITY: OnceLock<Arc<ServerConfig>> = OnceLock::new();

/// Remember the supervisor-provisioned identity. The first one wins.
pub fn install_identity(cert_der: Vec<u8>, key_pem: &str) -> Result<(), String> {
    let config = server_config(cert_der, key_pem)?;
    let _ = IDENTITY.set(config);
    Ok(())
}

pub fn identity() -> Option<Arc<ServerConfig>> {
    IDENTITY.get().cloned()
}

/// TLS 1.3 only. `cert_der` is the leaf certificate; `key_pem` is PKCS#8.
pub fn server_config(cert_der: Vec<u8>, key_pem: &str) -> Result<Arc<ServerConfig>, String> {
    let key_der = pem_body(key_pem)?;
    let key = PrivateKeyDer::try_from(key_der).map_err(|e| format!("identity key: {e}"))?;
    let cert = CertificateDer::from(cert_der);
    ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&TLS13])
    .map_err(|e| format!("tls13: {e}"))?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .map(Arc::new)
    .map_err(|e| format!("tunnel server config: {e}"))
}

fn pem_body(pem: &str) -> Result<Vec<u8>, String> {
    let b64: String = pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("identity pem: {e}"))
}

/// Accept one inner TLS connection and serve the MCP router on it.
/// Returns why the tunnel ended; the caller reports it to web.
pub async fn serve_tunnel(
    config: Arc<ServerConfig>,
    stream: PipeStream,
    router: axum::Router,
    ingress: McpIngress,
    timeouts: TunnelTimeouts,
) -> &'static str {
    let activity = stream.activity();
    let acceptor = TlsAcceptor::from(config);
    let tls = match tokio::time::timeout(timeouts.handshake, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(_)) => return "handshake_failed",
        Err(_) => return "handshake_timeout",
    };
    activity.touch();
    let io = hyper_util::rt::TokioIo::new(Watched {
        inner: tls,
        activity: activity.clone(),
    });
    let service = TunnelService {
        router,
        ingress,
        activity: activity.clone(),
        body_read: timeouts.body_read,
    };
    // hyper's own header timer also runs on a connection where no request
    // began: it would close a silent tunnel long before its idle time.
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(None)
        .serve_connection(io, service);
    tokio::pin!(connection);
    let (why, last) = tokio::select! {
        _ = &mut connection => return TUNNEL_CLOSED_DONE,
        () = activity.headers_stalled(timeouts.header_read) => return TUNNEL_CLOSED_HEADERS,
        () = activity.idle_for(timeouts.idle) => (TUNNEL_CLOSED_IDLE, TUNNEL_LAST_ANSWER),
        () = activity.refused_too_often() => (TUNNEL_CLOSED_UNAUTHORIZED, TUNNEL_LAST_ANSWER),
        () = tokio::time::sleep(timeouts.max_life) => (TUNNEL_CLOSED_MAX_LIFE, TUNNEL_LAST_CALL),
    };
    // No other request is read, and the answer under way is written whole.
    connection.as_mut().graceful_shutdown();
    let _ = tokio::time::timeout(last, connection).await;
    why
}

struct TunnelService {
    router: axum::Router,
    ingress: McpIngress,
    /// Told when a request starts and how it ended.
    activity: Activity,
    body_read: Duration,
}

/// The answer to a body that could not be read: too large, or broken.
fn body_error_status(
    e: &(dyn std::error::Error + Send + Sync + 'static),
) -> axum::http::StatusCode {
    if e.is::<http_body_util::LengthLimitError>() {
        axum::http::StatusCode::PAYLOAD_TOO_LARGE
    } else {
        axum::http::StatusCode::BAD_REQUEST
    }
}

impl hyper::service::Service<hyper::Request<hyper::body::Incoming>> for TunnelService {
    type Response = axum::response::Response;
    type Error = std::convert::Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, mut req: hyper::Request<hyper::body::Incoming>) -> Self::Future {
        use axum::response::IntoResponse;
        use http_body_util::BodyExt;
        req.extensions_mut().insert(self.ingress.clone());
        let verified = TicketVerified::default();
        req.extensions_mut().insert(verified.clone());
        let router = self.router.clone();
        let activity = self.activity.clone();
        let body_read = self.body_read;
        activity.started();
        Box::pin(async move {
            // The whole body arrives in time or the request is refused: a
            // request in flight holds the tunnel, so it must not stall.
            let (parts, body) = req.into_parts();
            let limited =
                http_body_util::Limited::new(body, crate::upstream_http::MAX_UPSTREAM_BODY_BYTES);
            let resp = match tokio::time::timeout(body_read, limited.collect()).await {
                Err(_) => axum::http::StatusCode::REQUEST_TIMEOUT.into_response(),
                Ok(Err(e)) => body_error_status(&*e).into_response(),
                Ok(Ok(collected)) => {
                    let body = axum::body::Body::from(collected.to_bytes());
                    match router
                        .oneshot(hyper::Request::from_parts(parts, body))
                        .await
                    {
                        Ok(resp) => resp,
                        Err(infallible) => match infallible {},
                    }
                }
            };
            activity.finished(resp.status().as_u16(), verified.is_set());
            Ok(resp)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use tokio::io::duplex;
    use tokio_rustls::TlsConnector;

    fn test_identity() -> (Vec<u8>, String, String) {
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["vauban-proxy-mcp.internal".into()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        let der = cert.der().to_vec();
        let pin = crate::tls_pin::spki_sha256_fingerprint(&cert.der().clone()).expect("pin");
        (der, key.serialize_pem(), pin)
    }

    #[tokio::test]
    async fn attack_tunnel_spki_mismatch_is_rejected() {
        let (der, key_pem, pin) = test_identity();
        let server = server_config(der, &key_pem).expect("server");
        let (client_io, server_io) = duplex(4096);
        let acceptor = TlsAcceptor::from(server);
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
        let bad =
            crate::tls_pin::build_tls_config("SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=")
                .expect("cfg");
        let connect = TlsConnector::from(bad)
            .connect(
                "vauban-proxy-mcp.internal".try_into().expect("name"),
                client_io,
            )
            .await;
        assert!(
            connect.is_err(),
            "a mismatched SPKI pin must refuse the handshake"
        );
        let _ = server_task.await;
        assert!(pin.starts_with("SHA256:"));
    }

    #[test]
    fn pipe_stream_round_trips_bytes() {
        let (stream, ends) = PipeStream::pair(TUNNEL_INBOUND_BYTES);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async move {
            ends.inbound.try_send(b"abc".to_vec()).expect("send");
            drop(ends.inbound);
            let mut got = Vec::new();
            let mut stream = stream;
            tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut got)
                .await
                .expect("read");
            assert_eq!(got, b"abc");
        });
    }

    #[test]
    fn battle_sixteen_pipe_streams() {
        let barrier = Arc::new(Barrier::new(16));
        let mut joins = Vec::new();
        for i in 0..16 {
            let barrier = Arc::clone(&barrier);
            joins.push(std::thread::spawn(move || {
                barrier.wait();
                let (stream, ends) = PipeStream::pair(TUNNEL_INBOUND_BYTES);
                let payload = vec![i as u8; 64];
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("rt");
                rt.block_on(async move {
                    ends.inbound.try_send(payload.clone()).expect("send");
                    drop(ends.inbound);
                    let mut got = Vec::new();
                    let mut stream = stream;
                    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut got)
                        .await
                        .expect("read");
                    assert_eq!(got, payload);
                });
            }));
        }
        for join in joins {
            join.join().expect("thread");
        }
    }

    /// A tunnel served on an in-memory pipe, with short limits; returns the
    /// client's TLS stream and the task giving the tunnel's end reason.
    async fn tunnel_with(
        timeouts: TunnelTimeouts,
    ) -> (
        tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<&'static str>,
    ) {
        // As `/mcp` does once the ticket verified.
        let router = axum::Router::new().route(
            "/mcp",
            axum::routing::post(
                |axum::Extension(v): axum::Extension<TicketVerified>| async move {
                    v.mark();
                    "ok"
                },
            ),
        );
        tunnel_serving(timeouts, router).await
    }

    /// A tunnel whose `/mcp` always answers 401, as for a bad ticket.
    async fn refusing_tunnel(
        timeouts: TunnelTimeouts,
    ) -> (
        tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<&'static str>,
    ) {
        let router = axum::Router::new().route(
            "/mcp",
            axum::routing::post(|| async { axum::http::StatusCode::UNAUTHORIZED }),
        );
        tunnel_serving(timeouts, router).await
    }

    async fn tunnel_serving(
        timeouts: TunnelTimeouts,
        router: axum::Router,
    ) -> (
        tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
        tokio::task::JoinHandle<&'static str>,
    ) {
        let (der, key_pem, pin) = test_identity();
        let server = server_config(der, &key_pem).expect("server");
        let (stream, mut ends) = PipeStream::pair(TUNNEL_INBOUND_BYTES);
        let (client_io, mut relay_io) = duplex(1 << 16);
        // Relay: client bytes into the pipe, pipe bytes back to the client.
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = vec![0u8; 8192];
            loop {
                tokio::select! {
                    n = relay_io.read(&mut buf) => match n {
                        Ok(0) | Err(_) => return,
                        Ok(n) => { if ends.inbound.try_send(buf[..n].to_vec()).is_err() { return; } }
                    },
                    out = ends.outbound.recv() => match out {
                        Some(bytes) => { if relay_io.write_all(&bytes).await.is_err() { return; } }
                        None => return,
                    },
                }
            }
        });
        let ingress = McpIngress::Tunnel {
            tunnel_id: 1,
            client_ip: "203.0.113.4".into(),
        };
        let task = tokio::spawn(serve_tunnel(server, stream, router, ingress, timeouts));
        let cfg = crate::tls_pin::build_tls_config(&pin).expect("cfg");
        let tls = TlsConnector::from(cfg)
            .connect(
                "vauban-proxy-mcp.internal".try_into().expect("name"),
                client_io,
            )
            .await
            .expect("handshake");
        (tls, task)
    }

    fn short(idle: u64, header: u64, life: u64) -> TunnelTimeouts {
        TunnelTimeouts {
            handshake: Duration::from_secs(5),
            idle: Duration::from_millis(idle),
            header_read: Duration::from_millis(header),
            body_read: Duration::from_secs(5),
            max_life: Duration::from_millis(life),
        }
    }

    /// Slowloris: one byte now and then, never a full request. The header
    /// deadline ends the tunnel; bytes alone do not keep it alive.
    #[tokio::test]
    async fn attack_a_trickled_request_does_not_hold_the_tunnel() {
        use tokio::io::AsyncWriteExt;
        let (mut tls, task) = tunnel_with(short(400, 200, 60_000)).await;
        for b in b"POST /mcp HTTP/1.1\r\n" {
            if tls.write_all(&[*b]).await.is_err() {
                break;
            }
            let _ = tls.flush().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            if task.is_finished() {
                break;
            }
        }
        let reason = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the tunnel ends")
            .unwrap();
        assert_eq!(reason, TUNNEL_CLOSED_HEADERS);
    }

    /// Requests keep a tunnel alive; silence ends it after the idle time,
    /// and nothing outlives the maximum life.
    #[tokio::test]
    async fn completed_requests_keep_a_tunnel_and_its_life_is_bounded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut tls, task) = tunnel_with(short(300, 1_000, 60_000)).await;
        let req = b"POST /mcp HTTP/1.1\r\nhost: x\r\ncontent-length: 0\r\n\r\n";
        for _ in 0..3 {
            tls.write_all(req).await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = tls.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("200"));
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(!task.is_finished(), "each request kept it alive");
        let reason = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reason, "idle");

        let (_tls, task) = tunnel_with(short(60_000, 60_000, 200)).await;
        let reason = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reason, "max_life");
    }

    const REQ: &[u8] = b"POST /mcp HTTP/1.1\r\nhost: x\r\ncontent-length: 0\r\n\r\n";

    /// One request on the tunnel; the status line it gets back.
    async fn ask(tls: &mut tokio_rustls::client::TlsStream<tokio::io::DuplexStream>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if tls.write_all(REQ).await.is_err() {
            return String::new();
        }
        let mut buf = vec![0u8; 512];
        match tls.read(&mut buf).await {
            Ok(n) => String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string(),
            Err(_) => String::new(),
        }
    }

    /// A 401 is no activity. Requests refused for a bad ticket
    /// do not keep the tunnel past its idle time.
    #[tokio::test]
    async fn attack_refused_requests_do_not_keep_a_tunnel() {
        // The tunnel is idle 400 ms after its handshake; a 401 at 300 ms
        // must not push that to 700 ms.
        let (mut tls, task) = refusing_tunnel(short(400, 1_000, 60_000)).await;
        assert!(ask(&mut tls).await.contains("401"));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(ask(&mut tls).await.contains("401"));
        let reason = tokio::time::timeout(Duration::from_millis(250), task)
            .await
            .expect("the 401s did not keep the tunnel")
            .unwrap();
        assert_eq!(reason, "idle");
    }

    /// The third 401 closes the tunnel, whatever its idle time.
    #[tokio::test]
    async fn the_third_refusal_closes_the_tunnel() {
        let (mut tls, task) = refusing_tunnel(short(60_000, 1_000, 60_000)).await;
        for _ in 0..TUNNEL_UNAUTHORIZED_LIMIT {
            assert!(ask(&mut tls).await.contains("401"));
        }
        let reason = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("the tunnel ends")
            .unwrap();
        assert_eq!(reason, TUNNEL_CLOSED_UNAUTHORIZED);
    }

    /// Battle: two hundred tunnels refused at once each close on their
    /// own third 401 (each answer really is a 401); none outlives it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_two_hundred_refused_tunnels_all_close() {
        let mut tasks = Vec::new();
        for _ in 0..200 {
            tasks.push(tokio::spawn(async {
                let (mut tls, task) = refusing_tunnel(short(60_000, 5_000, 60_000)).await;
                for _ in 0..TUNNEL_UNAUTHORIZED_LIMIT {
                    assert!(ask(&mut tls).await.contains("401"));
                }
                tokio::time::timeout(Duration::from_secs(10), task)
                    .await
                    .expect("the tunnel ends")
                    .unwrap()
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), TUNNEL_CLOSED_UNAUTHORIZED);
        }
    }

    /// Unit: a request in flight holds off the idle end; every answer
    /// given without a verified ticket counts as a refusal; only a request
    /// whose ticket verified renews the activity.
    #[tokio::test]
    async fn activity_counts_requests_not_refusals() {
        let activity = Activity::new();
        let before = activity.last();
        activity.started();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let held = tokio::time::timeout(
            Duration::from_millis(60),
            activity.idle_for(Duration::from_millis(10)),
        )
        .await;
        assert!(held.is_err(), "a request in flight is activity");
        activity.finished(401, true);
        assert_eq!(activity.last(), before, "a 401 renews nothing");
        activity.started();
        activity.finished(404, false);
        assert_eq!(activity.last(), before, "nor an answer before the ticket");
        let stalled = tokio::time::timeout(Duration::from_millis(50), activity.refused_too_often());
        assert!(stalled.await.is_err(), "two refusals are not the limit");
        activity.started();
        activity.finished(200, true);
        assert!(activity.last() > before, "a verified request renews it");
        // ... and counts the refusals from zero: three more in a row close.
        for _ in 0..TUNNEL_UNAUTHORIZED_LIMIT - 1 {
            activity.started();
            activity.finished(200, false);
        }
        let stalled = tokio::time::timeout(Duration::from_millis(50), activity.refused_too_often());
        assert!(stalled.await.is_err(), "the count started again");
        activity.started();
        activity.finished(200, false);
        tokio::time::timeout(Duration::from_millis(100), activity.refused_too_often())
            .await
            .expect("an answer without a ticket is the third refusal in a row");
    }

    /// Unit: a verified request resets the refusals; three in a row close.
    #[test]
    fn a_verified_request_counts_the_refusals_from_zero() {
        let activity = Activity::new();
        for _ in 0..TUNNEL_UNAUTHORIZED_LIMIT - 1 {
            activity.started();
            activity.finished(400, false);
        }
        activity.started();
        activity.finished(200, true);
        assert_eq!(
            activity.state().unauthorized,
            0,
            "reset by a verified request"
        );
        // A 401 is never a reset, even marked verified.
        activity.started();
        activity.finished(401, true);
        assert_eq!(activity.state().unauthorized, 1);
        for _ in 0..TUNNEL_UNAUTHORIZED_LIMIT - 1 {
            activity.started();
            activity.finished(404, false);
        }
        assert_eq!(
            activity.state().unauthorized,
            TUNNEL_UNAUTHORIZED_LIMIT,
            "three in a row"
        );
    }

    /// Unit: every status a client can provoke without a ticket counts.
    #[test]
    fn any_answer_without_a_ticket_is_a_refusal() {
        for status in [400u16, 401, 404, 405, 408, 413, 415, 422, 500] {
            let activity = Activity::new();
            activity.started();
            activity.finished(status, false);
            assert_eq!(activity.state().unauthorized, 1, "status {status}");
        }
    }

    /// Audit: requests refused before their ticket was read (here 400, as
    /// for bad JSON; 404 or 405 alike) neither keep the tunnel alive nor
    /// pile up: the third one closes it, before any idle deadline.
    #[tokio::test]
    async fn attack_requests_refused_before_the_ticket_do_not_keep_a_tunnel() {
        let router = axum::Router::new().route(
            "/mcp",
            axum::routing::post(|| async { axum::http::StatusCode::BAD_REQUEST }),
        );
        let (mut tls, task) = tunnel_serving(short(60_000, 1_000, 60_000), router).await;
        for _ in 0..TUNNEL_UNAUTHORIZED_LIMIT {
            assert!(ask(&mut tls).await.contains("400"));
        }
        let reason = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("the 400s did not keep the tunnel")
            .unwrap();
        assert_eq!(reason, TUNNEL_CLOSED_UNAUTHORIZED);
    }

    /// Headers then a body that never comes. Before, the
    /// request held the tunnel until its maximum life. Now it is answered
    /// 408 at the body deadline and the tunnel closes with it.
    #[tokio::test]
    async fn attack_a_stalled_body_does_not_hold_the_tunnel() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut timeouts = short(60_000, 1_000, 60_000);
        timeouts.body_read = Duration::from_millis(150);
        let (mut tls, task) = tunnel_with(timeouts).await;
        let stalled = b"POST /mcp HTTP/1.1\r\nhost: x\r\ncontent-length: 100\r\n\r\n{";
        tls.write_all(stalled).await.unwrap();
        let mut buf = vec![0u8; 512];
        let n = tls.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 408"));
        let reason = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("the stalled request did not hold the tunnel")
            .unwrap();
        assert_eq!(reason, "done");
    }

    /// A body larger than the router accepts is refused while it is read.
    #[tokio::test]
    async fn an_oversized_body_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut tls, _task) = tunnel_with(short(60_000, 1_000, 60_000)).await;
        let len = crate::upstream_http::MAX_UPSTREAM_BODY_BYTES + 1;
        let head = format!("POST /mcp HTTP/1.1\r\nhost: x\r\ncontent-length: {len}\r\n\r\n");
        tls.write_all(head.as_bytes()).await.unwrap();
        let _ = tls.write_all(&vec![b'a'; len]).await;
        let mut buf = vec![0u8; 512];
        let n = tls.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 413"));
    }

    /// Unit: a body over the limit is 413; a broken one is 400.
    #[tokio::test]
    async fn body_errors_are_named() {
        use http_body_util::BodyExt;
        let body = http_body_util::Full::new(bytes::Bytes::from(vec![0u8; 10]));
        let too_large = http_body_util::Limited::new(body, 5)
            .collect()
            .await
            .expect_err("over the limit");
        assert_eq!(
            body_error_status(&*too_large),
            axum::http::StatusCode::PAYLOAD_TOO_LARGE
        );
        let broken: Box<dyn std::error::Error + Send + Sync> = "connection reset".into();
        assert_eq!(
            body_error_status(&*broken),
            axum::http::StatusCode::BAD_REQUEST
        );
    }

    /// The leaf never queues more than the outbound bound for a tunnel
    /// whose bytes are not taken: the writer waits.
    #[tokio::test]
    async fn a_full_outbound_queue_makes_the_writer_wait() {
        use tokio::io::AsyncWriteExt;
        let (mut stream, mut ends) = PipeStream::pair(TUNNEL_INBOUND_BYTES);
        for _ in 0..TUNNEL_OUTBOUND_QUEUE {
            stream.write_all(b"x").await.unwrap();
        }
        // Accepted, held as the next chunk; the one after it must wait.
        stream.write_all(b"y").await.unwrap();
        let blocked =
            tokio::time::timeout(Duration::from_millis(100), stream.write_all(b"z")).await;
        assert!(blocked.is_err(), "the writer waits for room");
        assert!(ends.outbound.recv().await.is_some());
        tokio::time::timeout(Duration::from_millis(500), stream.write_all(b"z"))
            .await
            .expect("room again")
            .unwrap();
        // `z` waits behind a full queue until one more chunk is taken.
        assert!(ends.outbound.recv().await.is_some());
        tokio::time::timeout(Duration::from_millis(500), stream.flush())
            .await
            .expect("flush completes")
            .unwrap();
        drop(ends);
        assert!(stream.write_all(b"after").await.is_err(), "closed pipe");
    }

    /// A chunk waiting for room when the pipe closes: the next write and
    /// a flush both fail instead of hanging; a flush with room pending
    /// waits.
    #[tokio::test]
    async fn a_pipe_closed_with_a_chunk_waiting_fails_cleanly() {
        use std::future::poll_fn;
        use tokio::io::AsyncWriteExt;
        let (mut stream, ends) = PipeStream::pair(TUNNEL_INBOUND_BYTES);
        for _ in 0..TUNNEL_OUTBOUND_QUEUE {
            stream.write_all(b"x").await.unwrap();
        }
        stream.write_all(b"y").await.unwrap();
        let pending = poll_fn(|cx| match Pin::new(&mut stream).poll_flush(cx) {
            Poll::Pending => Poll::Ready(true),
            Poll::Ready(_) => Poll::Ready(false),
        })
        .await;
        assert!(pending, "flush waits while the chunk has no room");
        drop(ends);
        assert!(stream.write_all(b"z").await.is_err(), "write after close");

        let (mut stream, ends) = PipeStream::pair(TUNNEL_INBOUND_BYTES);
        for _ in 0..TUNNEL_OUTBOUND_QUEUE {
            stream.write_all(b"x").await.unwrap();
        }
        stream.write_all(b"y").await.unwrap();
        drop(ends);
        assert!(stream.flush().await.is_err(), "flush after close");
    }

    /// The end of an answer, accepted while the queue was full, reaches the
    /// agent though the tunnel ended before there was room for it.
    #[tokio::test]
    async fn the_end_of_an_answer_outlives_a_full_tunnel() {
        use tokio::io::AsyncWriteExt;
        let (mut stream, mut ends) = PipeStream::pair(TUNNEL_INBOUND_BYTES);
        for _ in 0..TUNNEL_OUTBOUND_QUEUE {
            stream.write_all(b"x").await.unwrap();
        }
        stream.write_all(b"the end").await.unwrap();
        drop(stream);
        let mut last = Vec::new();
        let all = async {
            while let Some(chunk) = ends.outbound.recv().await {
                last = chunk;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), all)
            .await
            .expect("the tunnel closes behind it");
        assert_eq!(last, b"the end");
    }

    /// A tunnel where nothing is asked stays open its idle time, before its
    /// first request and between two: the header limit counts from the first
    /// byte of a request.
    #[tokio::test]
    async fn e2e_a_silent_tunnel_stays_open_until_its_idle_time() {
        let (mut tls, task) = tunnel_with(short(1_000, 150, 60_000)).await;
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(ask(&mut tls).await.contains("200"));
        }
        let asked = Instant::now();
        let reason = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the tunnel ends")
            .unwrap();
        assert_eq!(reason, TUNNEL_CLOSED_IDLE);
        assert!(asked.elapsed() >= Duration::from_millis(900));
    }

    fn slow_router(wait: Duration, bytes: usize) -> axum::Router {
        axum::Router::new().route(
            "/mcp",
            axum::routing::post(
                move |axum::Extension(verified): axum::Extension<TicketVerified>| async move {
                    verified.mark();
                    tokio::time::sleep(wait).await;
                    vec![b'a'; bytes]
                },
            ),
        )
    }

    /// The end of a tunnel (here its longest life) does not cut the answer
    /// under way, however long it is.
    #[tokio::test]
    async fn e2e_the_end_of_a_tunnel_does_not_cut_the_last_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let router = slow_router(Duration::from_millis(400), 1 << 20);
        let (mut tls, task) = tunnel_serving(short(60_000, 1_000, 150), router).await;
        tls.write_all(REQ).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut got))
            .await
            .expect("the tunnel ends after the answer")
            .expect("ended by TLS, not cut");
        let at = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(got.len() - at, 1 << 20);
        assert_eq!(task.await.unwrap(), TUNNEL_CLOSED_MAX_LIFE);
    }

    /// At the end of its life a tunnel waits for the call it carries, longer
    /// than a call may last (its turn and its answer share one minute); one
    /// that is only idle waits for no more than its last bytes.
    #[test]
    fn limit_a_tunnel_at_the_end_of_its_life_waits_longer_than_a_call() {
        let call = crate::upstream_http::TOOLS_CALL_TIMEOUT;
        assert!(TUNNEL_LAST_CALL >= call + Duration::from_secs(10));
        assert_eq!(TUNNEL_LAST_CALL, Duration::from_secs(90));
        assert_eq!(TUNNEL_LAST_ANSWER, Duration::from_secs(10));
    }

    /// A call begun before the end of the tunnel's life, and that lasts
    /// longer than an idle tunnel would wait, still gets its answer.
    #[tokio::test]
    async fn e2e_a_long_call_outlives_the_end_of_its_tunnel() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let lasts = TUNNEL_LAST_ANSWER + Duration::from_secs(1);
        let router = slow_router(lasts, 1);
        let (mut tls, task) = tunnel_serving(short(60_000, 1_000, 150), router).await;
        tls.write_all(REQ).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(lasts * 2, tls.read_to_end(&mut got))
            .await
            .expect("the tunnel ends after the answer")
            .expect("ended by TLS, not cut");
        assert!(got.starts_with(b"HTTP/1.1 200"));
        assert_eq!(task.await.unwrap(), TUNNEL_CLOSED_MAX_LIFE);
    }

    /// At its end a tunnel reads no other request: one after another would
    /// make it live for ever.
    #[tokio::test]
    async fn attack_requests_in_a_row_do_not_outlive_the_tunnel() {
        use tokio::io::AsyncWriteExt;
        let router = slow_router(Duration::from_millis(100), 1);
        let (mut tls, task) = tunnel_serving(short(60_000, 1_000, 150), router).await;
        tls.write_all(&REQ.repeat(50)).await.unwrap();
        let begun = Instant::now();
        let reason = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("bounded")
            .unwrap();
        assert_eq!(reason, TUNNEL_CLOSED_MAX_LIFE);
        assert!(begun.elapsed() < Duration::from_secs(1));
    }

    /// The longest request fits the queue whatever records it comes in.
    #[test]
    fn limit_the_inbound_queue_holds_a_whole_request() {
        let (_stream, ends) = PipeStream::pair(TUNNEL_INBOUND_BYTES);
        for _ in 0..1024 {
            ends.inbound.try_send(vec![0; 1024]).expect("1 MiB fits");
        }
    }
}
