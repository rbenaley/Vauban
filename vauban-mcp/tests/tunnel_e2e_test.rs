//! The shim over its default transport: hop 1 on the bastion, then a
//! WebSocket that carries the TLS session the leaf ends. The fake bastion
//! does both, so what crosses the outside connection is seen too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use vauban_mcp::{session, trust, visit::Door};

const ASSET: &str = "00000000-0000-0000-0000-000000000001";
const VISIT: &str = "6f1c1f0e-3f0a-4c1e-9a54-0d3f3a1b2c3d";
const TICKET: &str = "vbw_tunnel_ticket";

/// (where, method or path, `Authorization`) of each request, in order.
type Seen = Arc<Mutex<Vec<(&'static str, String, String)>>>;

/// A TLS identity: its acceptor, its certificate in PEM, its pin.
fn identity(name: &str) -> (TlsAcceptor, String, String) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let _ = provider.as_ref().clone().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    let pin = vauban_mcp::inner::spki_pin_of_cert(cert.der()).unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    (acceptor, cert.pem(), format!("SHA256:{pin}"))
}

fn said(req: &Request<Incoming>) -> String {
    let said = req.headers().get("authorization");
    said.map_or("", |v| v.to_str().unwrap()).to_string()
}

struct Fake {
    port: u16,
    pin: String,
    leaf: TlsAcceptor,
    seen: Seen,
}

async fn bastion() -> (Arc<Fake>, String) {
    let (outside, ca_pem, _) = identity("localhost");
    let (leaf, _, pin) = identity("mcp.internal");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake = Arc::new(Fake {
        port: listener.local_addr().unwrap().port(),
        pin,
        leaf,
        seen: Seen::default(),
    });
    let ours = Arc::clone(&fake);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (outside, fake) = (outside.clone(), Arc::clone(&ours));
            tokio::spawn(async move {
                let Ok(tls) = outside.accept(tcp).await else {
                    return;
                };
                let service =
                    hyper::service::service_fn(move |req| at_the_door(req, Arc::clone(&fake)));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .with_upgrades()
                    .await;
            });
        }
    });
    (fake, ca_pem)
}

/// What the bastion itself reads: hop 1, the end of a visit, the tunnel.
async fn at_the_door(
    mut req: Request<Incoming>,
    fake: Arc<Fake>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_string();
    let line = ("door", path.clone(), said(&req));
    fake.seen.lock().unwrap().push(line);
    let whole = |out: Value| Ok(Response::new(Full::new(Bytes::from(out.to_string()))));
    if path != "/mcp/tunnel" {
        return whole(json!({
            "session_id": VISIT, "url": format!("https://localhost:{}/mcp", fake.port),
            "bearer": TICKET, "transport": "tunnel", "tunnel_spki": fake.pin,
        }));
    }
    let key = req.headers()["sec-websocket-key"].as_bytes().to_vec();
    let upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let io = TokioIo::new(upgrade.await.unwrap());
        let ws = WebSocketStream::from_raw_socket(io, Role::Server, None).await;
        at_the_leaf(ws, fake).await;
    });
    let mut out = Response::new(Full::default());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    for (name, value) in [("connection", "Upgrade"), ("upgrade", "websocket")] {
        out.headers_mut().insert(name, value.parse().unwrap());
    }
    let accept = derive_accept_key(&key).parse().unwrap();
    out.headers_mut().insert("sec-websocket-accept", accept);
    Ok(out)
}

/// The frames of the tunnel, given to the TLS end of the leaf. It ends with
/// the leaf's connection: a request the leaf drops cuts the tunnel.
async fn at_the_leaf<S>(ws: WebSocketStream<S>, fake: Arc<Fake>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (near, far) = tokio::io::duplex(65_536);
    let (mut read, mut write) = tokio::io::split(near);
    let (mut to_client, mut from_client) = ws.split();
    let inwards = tokio::spawn(async move {
        while let Some(Ok(message)) = from_client.next().await {
            if let Message::Binary(bytes) = message {
                write.write_all(&bytes).await.unwrap();
            }
        }
    });
    let outwards = tokio::spawn(async move {
        // The bastion pings at once.
        to_client.send(Message::Ping(vec![].into())).await.unwrap();
        let mut bytes = vec![0; 16_384];
        while let Ok(n @ 1..) = read.read(&mut bytes).await {
            let frame = Message::Binary(bytes[..n].to_vec().into());
            if to_client.send(frame).await.is_err() {
                return;
            }
        }
        let _ = to_client.close().await;
    });
    let tls = fake.leaf.accept(far).await.unwrap();
    let service = hyper::service::service_fn(|req| answer(req, Arc::clone(&fake)));
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(tls), service)
        .await;
    let _ = outwards.await;
    inwards.abort();
}

/// The leaf: an argument `cut` drops the connection once the request is
/// read, `silent` never answers.
async fn answer(
    req: Request<Incoming>,
    fake: Arc<Fake>,
) -> Result<Response<Full<Bytes>>, std::io::Error> {
    assert_eq!(req.uri().path(), "/mcp");
    let ticket = said(&req);
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap();
    let method = body["method"].as_str().unwrap().to_string();
    fake.seen.lock().unwrap().push(("leaf", method, ticket));
    match body["params"]["fate"].as_str() {
        Some("cut") => return Err(std::io::Error::other("cut")),
        Some("silent") => std::future::pending().await,
        _ => {}
    }
    let out = json!({"jsonrpc": "2.0", "id": body["id"], "result": {"echo": body["params"]}});
    Ok(Response::new(Full::new(Bytes::from(out.to_string()))))
}

impl Fake {
    /// How many times the leaf read `method`.
    fn ran(&self, method: &str) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|s| s.0 == "leaf" && s.1 == method)
            .count()
    }
}

fn folder(name: &str, ca_pem: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vauban-mcp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.pem"), ca_pem).unwrap();
    dir
}

/// The shim as a client starts it, without `--transport`.
struct Client {
    _shim: Child,
    stdin: ChildStdin,
    stdout: Lines<BufReader<ChildStdout>>,
}

impl Client {
    fn start(port: u16, dir: &std::path::Path) -> Self {
        let mut shim = Command::new(env!("CARGO_BIN_EXE_vauban-mcp"))
            .args(["--url", &format!("https://localhost:{port}")])
            .args(["--asset", ASSET, "--justification", "tunnel e2e test"])
            .arg("--ca-file")
            .arg(dir.join("ca.pem"))
            .env("VAUBAN_API_KEY", "vbn_test")
            .env("XDG_CONFIG_HOME", dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        Self {
            stdin: shim.stdin.take().unwrap(),
            stdout: BufReader::new(shim.stdout.take().unwrap()).lines(),
            _shim: shim,
        }
    }

    async fn ask(&mut self, id: u32, method: &str, params: Value) -> Value {
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let line = format!("{message}\n");
        self.stdin.write_all(line.as_bytes()).await.unwrap();
        let line = tokio::time::timeout(Duration::from_secs(20), self.stdout.next_line());
        let line = line.await.expect("the shim answers").unwrap().unwrap();
        serde_json::from_str(&line).unwrap()
    }
}

/// A call goes through the tunnel and its answer comes back. The ticket is
/// read by the leaf alone: the bastion's own door never sees it.
#[tokio::test]
async fn e2e_a_call_crosses_the_tunnel() {
    let (fake, ca_pem) = bastion().await;
    let dir = folder("tunnel", &ca_pem);
    let mut client = Client::start(fake.port, &dir);
    client.ask(1, "initialize", json!({})).await;
    // More than one frame, and more than one TLS record.
    let long = json!({"name": "echo", "arguments": {"text": "é".repeat(40_000)}});
    let out = client.ask(2, "tools/call", long.clone()).await;
    assert_eq!(out["id"], 2);
    assert_eq!(out["result"]["echo"], long);
    assert_eq!(fake.ran("tools/call"), 1);
    let ticket = format!("Bearer {TICKET}");
    for (place, what, said) in fake.seen.lock().unwrap().iter() {
        match *place {
            "leaf" => assert_eq!(*said, ticket, "{what}"),
            _ => assert!(!said.contains(TICKET), "{what}: {said}"),
        }
    }
    let known = std::fs::read_to_string(dir.join("vauban/known_mcp_hosts")).unwrap();
    assert!(known.contains(&fake.pin), "the key of the tunnel is kept");
    let _ = std::fs::remove_dir_all(dir);
}

/// Attack: the tunnel is cut once the leaf has the request. A call may have
/// run: it is not sent again, and the client is told so. A list changes
/// nothing: it is asked once more, on a new tunnel.
#[tokio::test]
async fn attack_a_tunnel_cut_after_the_call_never_runs_it_twice() {
    let (fake, ca_pem) = bastion().await;
    let dir = folder("tunnel-cut", &ca_pem);
    let mut client = Client::start(fake.port, &dir);
    client.ask(1, "initialize", json!({})).await;
    let out = client.ask(2, "tools/call", json!({"fate": "cut"})).await;
    assert_eq!(out["id"], 2);
    assert_eq!(out["error"]["message"], "vauban_outcome_unknown", "{out}");
    assert_eq!(fake.ran("tools/call"), 1);
    let out = client.ask(3, "tools/list", json!({"fate": "cut"})).await;
    assert_eq!(out["id"], 3);
    assert!(out.get("error").is_some(), "{out}");
    assert_ne!(out["error"]["message"], "vauban_outcome_unknown", "{out}");
    assert_eq!(fake.ran("tools/list"), 2);
    let out = client.ask(4, "tools/call", json!({"name": "echo"})).await;
    assert_eq!(out["result"]["echo"]["name"], "echo", "the visit goes on");
    let _ = std::fs::remove_dir_all(dir);
}

/// Attack: the answer of a call never comes. Past the limit it is said
/// unknown and never sent again; a list is asked once more, then given up.
#[tokio::test]
async fn attack_a_call_that_is_never_answered_is_sent_once() {
    let (fake, ca_pem) = bastion().await;
    let dir = folder("tunnel-silent", &ca_pem);
    let tls = trust::client_config(&trust::load_ca_file(&dir.join("ca.pem")).unwrap()).unwrap();
    let door = session::Bastion {
        http: trust::http_client(&tls).unwrap(),
        tls,
        url: format!("https://localhost:{}", fake.port),
        origin: format!("localhost:{}", fake.port),
        key: "vbn_test".to_string().into(),
        asset: ASSET.into(),
        justification: "silent leaf".into(),
        direct: false,
        hosts: dir.join("known"),
        answer_within: Duration::from_secs(2),
    };
    let hop = door.open(None).await.unwrap_or_else(|_| panic!("open"));
    let ask = |id: u32, method: &str| json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {"fate": "silent"}});
    let out = door.post(&hop, &ask(4, "tools/call")).await.unwrap();
    let out: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(out["id"], 4);
    assert_eq!(out["error"]["message"], "vauban_outcome_unknown", "{out}");
    assert_eq!(fake.ran("tools/call"), 1);
    let refused = door.post(&hop, &ask(5, "tools/list")).await.unwrap_err();
    assert_eq!(refused, "no answer within 2 s");
    assert_eq!(fake.ran("tools/list"), 2);
    let _ = std::fs::remove_dir_all(dir);
}

/// Without a key, or on a transport it does not know, the shim stops with
/// the reason, before it asks the bastion anything.
#[tokio::test]
async fn a_shim_that_cannot_start_says_why_and_asks_nothing() {
    let (fake, ca_pem) = bastion().await;
    let dir = folder("start", &ca_pem);
    let (empty, absent) = (dir.join("empty"), dir.join("absent"));
    std::fs::write(&empty, " \n").unwrap();
    let run = async |key: Option<&str>, extra: &[&str]| {
        let mut shim = Command::new(env!("CARGO_BIN_EXE_vauban-mcp"));
        shim.args(["--url", &format!("https://localhost:{}", fake.port)])
            .args(["--asset", ASSET, "--justification", "cannot start"])
            .arg("--ca-file")
            .arg(dir.join("ca.pem"))
            .args(extra)
            .env_remove("VAUBAN_API_KEY")
            .env("XDG_CONFIG_HOME", &dir)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        if let Some(key) = key {
            shim.env("VAUBAN_API_KEY", key);
        }
        let out = tokio::time::timeout(Duration::from_secs(20), shim.output());
        let out = out.await.expect("the shim stops").unwrap();
        assert!(!out.status.success(), "{extra:?}");
        assert!(out.stdout.is_empty(), "stdout carries messages only");
        String::from_utf8(out.stderr).unwrap()
    };
    let (empty, absent) = (empty.to_str().unwrap(), absent.to_str().unwrap());
    for (key, extra, why) in [
        (None, vec![], "set VAUBAN_API_KEY or pass --api-key-file"),
        (
            Some("  "),
            vec![],
            "set VAUBAN_API_KEY or pass --api-key-file",
        ),
        (
            Some("vbn_x"),
            vec!["--api-key-file", empty],
            "api key file is empty",
        ),
        (
            Some("vbn_x"),
            vec!["--api-key-file", absent],
            "api key file: ",
        ),
        (
            Some("vbn_x"),
            vec!["--transport", "carrier"],
            "transport must be tunnel or direct",
        ),
    ] {
        let said = run(key, &extra).await;
        assert!(said.contains(why), "{said}");
        assert!(!said.contains("vbn_x"), "{said}");
    }
    assert!(fake.seen.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}
