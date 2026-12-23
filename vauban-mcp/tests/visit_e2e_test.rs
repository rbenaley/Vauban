//! The shim itself, a process on stdio, against a fake bastion over TLS:
//! a refused opening is what the client reads, and an expired visit is
//! replaced without the client noticing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio_rustls::TlsAcceptor;

/// (path or method, ticket) of each request, in order.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Hop 1 answers 403 once, then opens visits that end in `ttl` seconds.
async fn bastion(ttl: i64) -> (u16, String, Seen) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, log) = (acceptor.clone(), Arc::clone(&log));
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service =
                    hyper::service::service_fn(move |req| answer(req, port, ttl, Arc::clone(&log)));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (port, cert.pem(), seen)
}

async fn answer(
    req: hyper::Request<hyper::body::Incoming>,
    port: u16,
    ttl: i64,
    log: Seen,
) -> Result<hyper::Response<Full<Bytes>>, std::convert::Infallible> {
    let hop1 = req.uri().path() == "/api/v1/mcp/sessions";
    let ticket = req.headers()["authorization"]
        .to_str()
        .unwrap()
        .trim_start_matches("Bearer ")
        .to_string();
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap();
    let mut log = log.lock().unwrap();
    let opens = log.iter().filter(|s| s.0 == "open").count();
    let (status, out) = if hop1 {
        log.push(("open".into(), ticket));
        match opens {
            0 => (
                403,
                json!({"error": "This asset requires an approval", "status": 403}),
            ),
            n => (
                200,
                json!({"url": format!("https://localhost:{port}/mcp"),
                       "bearer": format!("vbw_{n}"), "transport": "direct",
                       "expires_at": (chrono::Utc::now() + chrono::Duration::seconds(ttl)).to_rfc3339()}),
            ),
        }
    } else {
        log.push((body["method"].as_str().unwrap().to_string(), ticket));
        (
            200,
            json!({"jsonrpc": "2.0", "id": body["id"], "result": {}}),
        )
    };
    let out = if body.get("id").is_none() && !hop1 {
        String::new()
    } else {
        out.to_string()
    };
    let mut response = hyper::Response::new(Full::new(Bytes::from(out)));
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
    Ok(response)
}

struct Client {
    _shim: Child,
    stdin: ChildStdin,
    stdout: Lines<BufReader<ChildStdout>>,
}

impl Client {
    fn start(port: u16, ca: &std::path::Path) -> Self {
        let mut shim = Command::new(env!("CARGO_BIN_EXE_vauban-mcp"))
            .args(["--url", &format!("https://localhost:{port}")])
            .args(["--asset", "a-1", "--justification", "visit e2e test"])
            .args(["--transport", "direct", "--ca-file"])
            .arg(ca)
            .env("VAUBAN_API_KEY", "vbn_test")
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

    async fn send(&mut self, message: Value) {
        self.stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
    }

    async fn ask(&mut self, id: u32, method: &str) -> Value {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method}))
            .await;
        let line =
            tokio::time::timeout(std::time::Duration::from_secs(20), self.stdout.next_line())
                .await
                .expect("the shim answers")
                .unwrap()
                .expect("the shim still runs");
        serde_json::from_str(&line).unwrap()
    }
}

#[tokio::test]
async fn e2e_the_client_reads_the_refusal_and_never_sees_an_expiry() {
    // Replaced 5 s before its end: 2 s after it opened.
    let (port, ca_pem, seen) = bastion(7).await;
    let dir = std::env::temp_dir().join(format!("vauban-mcp-visit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, ca_pem).unwrap();
    let mut client = Client::start(port, &ca);

    let out = client.ask(1, "initialize").await;
    assert_eq!(
        out,
        json!({"jsonrpc": "2.0", "id": 1, "error": {
            "code": -32603,
            "message": "Vauban did not open the visit (HTTP 403): This asset requires an approval",
            "data": {"reason": "vauban_open_refused", "status": 403},
        }})
    );
    assert_eq!(client.ask(2, "initialize").await["result"], json!({}));
    client
        .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let out = client.ask(3, "tools/call").await;
    assert_eq!(out, json!({"jsonrpc": "2.0", "id": 3, "result": {}}));

    let seen = seen.lock().unwrap().clone();
    let seen: Vec<_> = seen.iter().map(|s| (s.0.as_str(), s.1.as_str())).collect();
    assert_eq!(
        seen,
        [
            ("open", "vbn_test"),
            ("open", "vbn_test"),
            ("initialize", "vbw_1"),
            ("notifications/initialized", "vbw_1"),
            ("open", "vbn_test"),
            ("initialize", "vbw_2"),
            ("notifications/initialized", "vbw_2"),
            ("tools/call", "vbw_2"),
        ]
    );
    let _ = std::fs::remove_dir_all(dir);
}
