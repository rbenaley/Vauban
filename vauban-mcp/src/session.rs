//! One visit: hop 1, then either direct HTTPS posts or one inner tunnel.

use crate::hop::{self, Hop1, OpenRefused};
use crate::inner::mcp_post_pinned;
use crate::relay::{self, PostError};
use crate::tofu::{self, TofuDecision};
use futures_util::{Sink, Stream};
use secrecy::ExposeSecret;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{Connector, connect_async_tls_with_config};

pub fn known_hosts_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("vauban").join("known_mcp_hosts")
}

/// Compare `advertised` with the pin stored for `origin` (an
/// [`tofu::origin_key`] of `--url`), learning it on first use.
pub fn accept_pin(origin: &str, advertised: &str, path: &Path) -> Result<String, String> {
    if tofu::origin_key(&format!("https://{origin}")).as_deref() != Ok(origin) {
        return Err(format!("{origin} is not a host:port origin; refusing"));
    }
    if !crate::pin::is_one_pin(advertised) {
        return Err(format!(
            "the MCP tunnel pin of {origin} is malformed; refusing"
        ));
    }
    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("known hosts dir: {e}"))?;
    }
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path.with_extension("lock"))
        .map_err(|e| format!("known hosts lock: {e}"))?;
    lock.lock().map_err(|e| format!("known hosts lock: {e}"))?;
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("known hosts: {e}")),
    };
    let mut store = tofu::parse_store(&text)
        .map_err(|e| format!("{}: {e}; correct it or remove it", path.display()))?;
    let legacy = tofu::legacy_keys(&store, origin);
    match tofu::observe(&mut store, origin, advertised) {
        TofuDecision::Mismatch if !store.contains_key(origin) => Err(format!(
            "MCP tunnel pin for {origin} differs from the legacy line `{}`; refusing. \
             Stored pin stays in {}",
            legacy.join("`, `"),
            path.display()
        )),
        TofuDecision::Mismatch => Err(format!(
            "MCP tunnel pin for {origin} changed; refusing. Stored pin stays in {}",
            path.display()
        )),
        TofuDecision::Learned => {
            write_store_atomic(path, &tofu::render_store(&store))?;
            tracing::info!(origin, pin = %advertised, "learned MCP tunnel pin; compare it with the asset page");
            Ok(advertised.to_string())
        }
        TofuDecision::Migrated => {
            write_store_atomic(path, &tofu::render_store(&store))?;
            tracing::info!(origin, legacy = %legacy.join(","), "migrated legacy MCP tunnel pin");
            Ok(advertised.to_string())
        }
        TofuDecision::Match => Ok(advertised.to_string()),
    }
}

/// Temp file in the same directory, mode 0600, then rename.
fn write_store_atomic(path: &Path, text: &str) -> Result<(), String> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("known hosts path has no file name")?;
    let tmp = path.with_file_name(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("known hosts write: {e}"));
    }
    Ok(())
}

/// Inner-TLS bytes over binary WebSocket frames. Control frames (the
/// bastion pings at once) are skipped, never surfaced as "no data".
struct WsIo<T> {
    inner: tokio_tungstenite::WebSocketStream<T>,
    buf: Vec<u8>,
    pos: usize,
}

impl<T> WsIo<T> {
    fn new(inner: tokio_tungstenite::WebSocketStream<T>) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pos < this.buf.len() {
                let n = (this.buf.len() - this.pos).min(buf.remaining());
                buf.put_slice(&this.buf[this.pos..this.pos + n]);
                this.pos += n;
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(bytes)))) => {
                    this.buf = bytes.to_vec();
                    this.pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(_))) => {}
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Ready(Ok(())) => {
                let n = buf.len();
                match Pin::new(&mut this.inner).start_send(Message::Binary(buf.to_vec().into())) {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(e) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
                }
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_close(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub async fn post_direct(
    client: &reqwest::Client,
    hop: &Hop1,
    body: &str,
) -> Result<String, PostError> {
    let response = client
        .post(&hop.url)
        .header(
            "authorization",
            format!("Bearer {}", hop.bearer.expose_secret()),
        )
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| PostError {
            text: format!("direct hop 2: {}", crate::error_chain(&e)),
            maybe_sent: !(e.is_connect() || e.is_builder()),
        })?;
    let status = response.status().as_u16();
    let text = response
        .text()
        .await
        .map_err(|e| PostError::maybe_sent(format!("direct body: {e}")))?;
    answered(body, status, text)
}

/// `text`, unless the answer to the request `body` was lost behind the
/// connection: Vauban's relay, or a gateway before it, answers with an empty
/// body or a page of its own, and the request may have run. A refusal (4xx)
/// came before it ran; 408 may come from a gateway that waited for it.
fn answered(body: &str, status: u16, text: String) -> Result<String, PostError> {
    let expects = serde_json::from_str::<serde_json::Value>(body)
        .is_ok_and(|request| request.get("id").is_some_and(|id| !id.is_null()));
    let refused = (400..500).contains(&status) && status != 408;
    if !expects || refused || crate::is_answer(&text) {
        return Ok(text);
    }
    let lost = format!("direct hop 2: HTTP {status} without a JSON-RPC answer");
    Err(PostError::maybe_sent(lost))
}

/// The pin the tunnel of this visit must show, or why it is refused.
fn tunnel_pin(hop: &Hop1, cli_origin: &str, hosts: &Path) -> Result<String, String> {
    let pin = hop
        .tunnel_spki
        .as_deref()
        .ok_or("hop 1 did not return tunnel_spki")?;
    if tofu::origin_key(&hop.url)? != cli_origin {
        return Err("hop 2 url is not on the --url origin; refusing".into());
    }
    accept_pin(cli_origin, pin, hosts)
}

/// `cli_origin` is [`tofu::origin_key`] of `--url`. The pin is filed
/// under it, whatever URL hop 1 returned.
pub async fn post_tunnel(
    hop: &Hop1,
    cli_origin: &str,
    body: &str,
    hosts: &Path,
    tls: &std::sync::Arc<rustls::ClientConfig>,
) -> Result<String, PostError> {
    let pin = tunnel_pin(hop, cli_origin, hosts)?;
    let host = tofu::origin_host(cli_origin);
    let ws_url = hop::tunnel_ws_url(&hop.url)?;
    let connect = connect_async_tls_with_config(
        &ws_url,
        None,
        false,
        Some(Connector::Rustls(std::sync::Arc::clone(tls))),
    );
    let (ws, _) = tokio::time::timeout(crate::trust::CONNECT_WITHIN, connect)
        .await
        .map_err(|_| "tunnel websocket: no connection in time")?
        .map_err(|e| format!("tunnel websocket: {}", crate::error_chain(&e)))?;
    mcp_post_pinned(
        WsIo::new(ws),
        host,
        &pin,
        hop.bearer.expose_secret(),
        body.as_bytes(),
    )
    .await
}

/// Longest wait for an answer. Vauban ends a request it relays after two
/// minutes at most: past that the network lost the answer (a laptop that
/// slept, a changed Wi-Fi), and nothing else would ever say so.
pub const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(150);

/// `post`, given up after `within`: the request may have run.
async fn answered_within(
    within: std::time::Duration,
    post: impl Future<Output = Result<String, PostError>>,
) -> Result<String, PostError> {
    tokio::time::timeout(within, post)
        .await
        .unwrap_or_else(|_| {
            let text = format!("no answer within {} s", within.as_secs());
            Err(PostError::maybe_sent(text))
        })
}

/// The bastion of the command line, and how to reach it.
pub struct Bastion {
    pub http: reqwest::Client,
    pub tls: std::sync::Arc<rustls::ClientConfig>,
    pub url: String,
    /// [`tofu::origin_key`] of `url`.
    pub origin: String,
    pub key: secrecy::SecretString,
    pub asset: String,
    pub justification: String,
    /// `--transport direct`; else the tunnel.
    pub direct: bool,
    pub hosts: PathBuf,
    /// [`ANSWER_WITHIN`].
    pub answer_within: std::time::Duration,
}

impl crate::visit::Door for Bastion {
    async fn open(&self, replaces: Option<uuid::Uuid>) -> Result<Hop1, OpenRefused> {
        let hop = hop::open_session(
            &self.http,
            &self.url,
            &self.key,
            &self.asset,
            &self.justification,
            replaces,
        )
        .await?;
        // A visit no request can use is ended here, and its refusal told.
        if !self.direct
            && let Err(why) = tunnel_pin(&hop, &self.origin, &self.hosts)
        {
            hop::close_refused(&self.http, &self.url, &self.key, hop.session_id).await;
            return Err(why.into());
        }
        Ok(hop)
    }

    async fn post(&self, hop: &Hop1, request: &serde_json::Value) -> Result<String, String> {
        let raw = request.to_string();
        if self.direct {
            relay::relay(request, false, || {
                answered_within(self.answer_within, post_direct(&self.http, hop, &raw))
            })
            .await
        } else {
            relay::relay(request, true, || {
                let post = post_tunnel(hop, &self.origin, &raw, &self.hosts, &self.tls);
                answered_within(self.answer_within, post)
            })
            .await
        }
    }

    async fn close(&self, hop: &Hop1) -> Result<(), String> {
        match hop.session_id {
            Some(id) => hop::close_session(&self.http, &self.url, &self.key, id).await,
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::AsyncReadExt;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    /// The relay or a gateway answers for a call whose answer it lost: the
    /// agent is told that it may have run, not only that nothing came.
    #[test]
    fn attack_a_lost_answer_is_never_said_harmless() {
        let call = r#"{"id":4,"method":"tools/call"}"#;
        let note = r#"{"method":"notifications/initialized"}"#;
        let pages = ["", "<html>Bad Gateway", r#"{"message":"Bad gateway"}"#];
        for (status, lost) in [
            (200, true),
            (400, false),
            (407, false),
            (408, true),
            (409, false),
            (499, false),
            (500, true),
            (502, true),
            (504, true),
        ] {
            for page in pages {
                let said = answered(call, status, page.into());
                assert_eq!(said.is_err_and(|e| e.maybe_sent), lost, "{status} {page}");
                assert_eq!(answered(note, status, page.into()), Ok(page.into()));
            }
            for answer in [
                r#"{"id":4,"result":{}}"#,
                r#"{"id":null,"error":{"code":1}}"#,
            ] {
                assert_eq!(answered(call, status, answer.into()), Ok(answer.into()));
            }
        }
    }

    /// The bastion pings before the first TLS record: the read must wait
    /// for the binary frame, not stall on the ping.
    #[tokio::test]
    async fn control_frames_do_not_stall_the_tunnel_read() {
        let (client, server) = tokio::io::duplex(4096);
        let mut server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
        let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let mut io = WsIo::new(client);
        tokio::spawn(async move {
            server.send(Message::Ping(vec![].into())).await.unwrap();
            server.send(Message::Text("noise".into())).await.unwrap();
            server
                .send(Message::Binary(b"hello".to_vec().into()))
                .await
                .unwrap();
            server.send(Message::Close(None)).await.unwrap();
            while server.next().await.is_some() {}
        });
        let mut got = [0u8; 5];
        tokio::time::timeout(std::time::Duration::from_secs(5), io.read_exact(&mut got))
            .await
            .expect("tunnel read stalled on a control frame")
            .unwrap();
        assert_eq!(&got, b"hello");
        let mut rest = Vec::new();
        io.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "Close must read as end of stream");
    }

    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Barrier};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vauban-mcp-{name}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
        ));
        dir.join("vauban").join("known_mcp_hosts")
    }

    #[test]
    fn learned_pin_is_written_0600_and_matches_after() {
        let path = scratch("learn");
        assert!(accept_pin("b.example:443", "SHA256:aaaa", &path).is_ok());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(accept_pin("b.example:443", "SHA256:aaaa", &path).is_ok());
        assert!(accept_pin("b.example:443", "SHA256:bbbb", &path).is_err());
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "b.example:443 SHA256:aaaa\n");
    }

    #[test]
    fn battle_eight_writers_keep_one_entry_per_origin() {
        let path = Arc::new(scratch("battle"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            path.as_ref(),
            "shared.example SHA256:s0\nH3.example SHA256:pin3\n",
        )
        .unwrap();
        let barrier = Arc::new(Barrier::new(8));
        let mut joins = Vec::new();
        for i in 0..8 {
            let path = Arc::clone(&path);
            let barrier = Arc::clone(&barrier);
            joins.push(std::thread::spawn(move || {
                barrier.wait();
                let own = format!("h{i}.example:443");
                accept_pin(&own, &format!("SHA256:pin{i}"), &path).unwrap();
                let shared = accept_pin("shared.example:443", &format!("SHA256:s{i}"), &path);
                (i, shared.is_ok())
            }));
        }
        let winners: Vec<usize> = joins
            .into_iter()
            .map(|j| j.join().unwrap())
            .filter(|(_, ok)| *ok)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            winners,
            vec![0],
            "only the legacy pin of shared.example is accepted"
        );
        let store = tofu::parse_store(&std::fs::read_to_string(path.as_ref()).unwrap()).unwrap();
        assert_eq!(store.len(), 9);
        assert!(
            store.keys().all(|k| k.contains(':')),
            "no port-less line survives: {store:?}"
        );
        assert_eq!(
            store.get("shared.example:443").map(String::as_str),
            Some("SHA256:s0")
        );
        for i in 0..8 {
            assert_eq!(
                store.get(&format!("h{i}.example:443")).map(String::as_str),
                Some(format!("SHA256:pin{i}").as_str())
            );
        }
        let leftovers = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn legacy_file_is_migrated_once_and_written_0600() {
        let path = scratch("migrate");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "B.example SHA256:aaaa\nc.example:443 SHA256:cccc\n").unwrap();
        assert!(accept_pin("b.example:8443", "SHA256:aaaa", &path).is_ok());
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            "b.example:8443 SHA256:aaaa\nc.example:443 SHA256:cccc\n"
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(accept_pin("b.example:8443", "SHA256:aaaa", &path).is_ok());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    /// Attack: a hostile bastion advertises a pin with a second line, which
    /// would write the pin of another bastion in the file.
    #[test]
    fn attack_a_pin_with_a_second_line_is_refused_and_the_store_is_unchanged() {
        let path = scratch("two-lines");
        accept_pin("b.example:443", "SHA256:aaaa", &path).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        let long = format!("SHA256:{}", "a".repeat(65));
        for pin in [
            "SHA256:cccc\nb.example:443 SHA256:evil",
            "SHA256:cccc\rb.example:443 SHA256:evil",
            "SHA256:cc cc",
            "SHA256:",
            "cccc",
            "",
            long.as_str(),
        ] {
            let refused = accept_pin("z.example:443", pin, &path).unwrap_err();
            assert!(refused.contains("malformed"), "{refused}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before, "{pin:?}");
        }
        assert!(accept_pin("z.example:443", "SHA256:cccc", &path).is_ok());
    }

    #[test]
    fn legacy_mismatch_names_the_line_and_keeps_the_file() {
        let path = scratch("legacy-mismatch");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let before = "Bastion.example SHA256:aaaa\n";
        std::fs::write(&path, before).unwrap();
        let err = accept_pin("bastion.example:443", "SHA256:evil", &path).unwrap_err();
        assert!(err.contains("legacy line `Bastion.example`"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[tokio::test]
    async fn attack_hop1_cannot_plant_a_legacy_line() {
        let path = scratch("plant");
        for bare in [
            "evil.example",
            "Evil.Example:443",
            "evil.example.:443",
            "evil.example:0443",
        ] {
            assert!(accept_pin(bare, "SHA256:aaaa", &path).is_err(), "{bare}");
        }
        assert!(!path.exists(), "a refused origin must not create the store");

        let hop = Hop1 {
            session_id: None,
            url: "https://evil.example/mcp".into(),
            bearer: secrecy::SecretString::from("vbw_x".to_string()),
            transport: "tunnel".into(),
            tunnel_spki: Some("SHA256:evil".into()),
            lasts: None,
        };
        let tls = crate::trust::client_config(&[]).expect("tls");
        let err = post_tunnel(&hop, "b.example:443", "{}", &path, &tls)
            .await
            .unwrap_err();
        assert!(err.text.contains("not on the --url origin"), "{err:?}");
        assert!(!err.maybe_sent);
        assert!(!path.exists());

        accept_pin("b.example:443", "SHA256:aaaa", &path).unwrap();
        let store = tofu::parse_store(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(
            store.keys().all(|k| k.contains(':')),
            "only host:port keys are ever written: {store:?}"
        );
    }

    #[test]
    fn battle_eight_writers_migrate_a_legacy_file_once() {
        let path = Arc::new(scratch("battle-legacy"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path.as_ref(), "shared.example SHA256:ssss\n").unwrap();
        let barrier = Arc::new(Barrier::new(8));
        let joins: Vec<_> = (0..8)
            .map(|i| {
                let path = Arc::clone(&path);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let pin = if i % 2 == 0 {
                        "SHA256:ssss"
                    } else {
                        "SHA256:evil"
                    };
                    accept_pin("shared.example:443", pin, &path).is_ok() == (i % 2 == 0)
                })
            })
            .collect();
        for join in joins {
            assert!(join.join().unwrap(), "same pin accepted, other pin refused");
        }
        let text = std::fs::read_to_string(path.as_ref()).unwrap();
        assert_eq!(
            text, "shared.example:443 SHA256:ssss\n",
            "one host:port line, no legacy line"
        );
    }

    #[test]
    fn tunnel_key_comes_from_the_cli_origin() {
        let src = include_str!("session.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap();
        let start = prod.find("fn tunnel_pin(").unwrap();
        let body = &prod[start..];
        assert!(body.contains("accept_pin(cli_origin,"));
        assert!(body.contains("let pin = tunnel_pin(hop, cli_origin, hosts)?;"));
        assert!(body.contains("tunnel_pin(&hop, &self.origin, &self.hosts)"));
        assert!(!body.contains("host_of("));
        assert!(!prod.contains("\"http://\""));
        assert!(!prod.contains("\"ws://\""));
        assert!(!prod.contains("std::fs::write("));
        for write in [
            "store.get(",
            "store.insert(",
            "store.remove(",
            "store.entry(",
        ] {
            assert!(
                !prod.contains(write),
                "the TOFU map belongs to tofu.rs ({write})"
            );
        }
        let accept = prod.find("pub fn accept_pin(").unwrap();
        let accept = &prod[accept..];
        assert!(
            accept.contains(
                "tofu::origin_key(&format!(\"https://{origin}\")).as_deref() != Ok(origin)"
            )
        );
        assert!(accept.contains("TofuDecision::Migrated => {\n            write_store_atomic("));
    }
}
