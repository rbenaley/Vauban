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

const ASSET: &str = "00000000-0000-0000-0000-000000000001";
/// Hop 1 answers a visit on another host for this one, and a visit whose
/// tunnel pin is not the one known for the next.
const ELSEWHERE: &str = "00000000-0000-0000-0000-000000000002";
const OTHER_PIN: &str = "00000000-0000-0000-0000-000000000003";
const VISIT: &str = "6f1c1f0e-3f0a-4c1e-9a54-0d3f3a1b2c3d";

/// Hop 1 answers 403 once, then opens visits that end in `ttl` seconds.
async fn bastion(ttl: i64) -> (u16, String, Seen) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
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
    let path = req.uri().path().to_string();
    let hop1 = path == "/api/v1/mcp/sessions";
    let ticket = req.headers()["authorization"]
        .to_str()
        .unwrap()
        .trim_start_matches("Bearer ")
        .to_string();
    let body = req.into_body().collect().await.unwrap().to_bytes();
    if path.ends_with("/terminate") {
        assert_eq!(path, format!("/api/v1/sessions/{VISIT}/terminate"));
        log.lock().unwrap().push(("close".into(), ticket));
        return Ok(hyper::Response::new(Full::new(Bytes::from("{}"))));
    }
    let body: Value = serde_json::from_slice(&body).unwrap();
    if body["method"] == "test/silence" {
        log.lock().unwrap().push(("silence".into(), ticket.clone()));
        std::future::pending::<()>().await;
    }
    let mut log = log.lock().unwrap();
    let opens = log
        .iter()
        .filter(|s| s.0 == "open" || s.0 == "follow")
        .count();
    let (status, out) = if hop1 {
        // Only a visit that follows another names it.
        let said = if body["replaces"] == VISIT {
            "follow"
        } else {
            assert_eq!(body["replaces"], Value::Null);
            "open"
        };
        log.push((said.into(), ticket));
        match opens {
            _ if body["asset_id"] == ELSEWHERE => (
                200,
                json!({"session_id": VISIT, "url": "https://elsewhere.example/mcp",
                       "bearer": "vbw_1", "transport": "direct"}),
            ),
            _ if body["asset_id"] == OTHER_PIN => (
                200,
                json!({"session_id": VISIT, "url": format!("https://localhost:{port}/mcp"),
                       "bearer": "vbw_1", "transport": "tunnel", "tunnel_spki": "SHA256:other"}),
            ),
            0 => (
                403,
                json!({"error": "This asset requires an approval", "status": 403}),
            ),
            n => (
                200,
                json!({"session_id": VISIT, "url": format!("https://localhost:{port}/mcp"),
                       "bearer": format!("vbw_{n}"), "transport": "direct",
                       "expires_at": (chrono::Utc::now() + chrono::Duration::seconds(ttl)).to_rfc3339()}),
            ),
        }
    } else {
        log.push((body["method"].as_str().unwrap().to_string(), ticket));
        match body["method"].as_str() {
            // As the leaf refuses a visit that ended, without its `id`.
            Some("test/ended") => (
                401,
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32004, "message": "session_terminated"}}),
            ),
            // As a gateway answers for a relay that lost the answer.
            Some("test/gateway") => (502, json!({"message": "Bad gateway"})),
            // As the leaf refuses a direct client on a tunnel asset.
            Some("test/tunnel") => (
                403,
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32003, "message": "tunnel_required"}}),
            ),
            _ => (
                200,
                json!({"jsonrpc": "2.0", "id": body["id"], "result": {}}),
            ),
        }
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

fn tempdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("vauban-mcp-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One program is started at a time. macOS makes a pipe, then marks it as
/// private, in two steps: a program started between the two keeps a copy of
/// the stdin of another shim, whose closing is then never seen.
static STARTING: Mutex<()> = Mutex::new(());

struct Client {
    shim: Child,
    stdin: ChildStdin,
    stdout: Lines<BufReader<ChildStdout>>,
}

impl Client {
    fn start(port: u16, ca: &std::path::Path) -> Self {
        let starting = STARTING.lock().unwrap_or_else(|e| e.into_inner());
        let mut shim = Command::new(env!("CARGO_BIN_EXE_vauban-mcp"))
            .args(["--url", &format!("https://localhost:{port}")])
            .args(["--asset", ASSET, "--justification", "visit e2e test"])
            .args(["--transport", "direct", "--ca-file"])
            .arg(ca)
            .env("VAUBAN_API_KEY", "vbn_test")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        drop(starting);
        Self {
            stdin: shim.stdin.take().unwrap(),
            stdout: BufReader::new(shim.stdout.take().unwrap()).lines(),
            shim,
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
        self.read().await
    }

    async fn read(&mut self) -> Value {
        let line =
            tokio::time::timeout(std::time::Duration::from_secs(20), self.stdout.next_line())
                .await
                .expect("the shim answers")
                .unwrap()
                .expect("the shim still runs");
        serde_json::from_str(&line).unwrap()
    }
}

/// A client of a bastion whose first opening, refused, is behind it.
async fn opened(name: &str) -> (Client, Seen, std::path::PathBuf) {
    let (port, ca_pem, seen) = bastion(600).await;
    let dir = std::env::temp_dir().join(format!("vauban-mcp-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.pem"), ca_pem).unwrap();
    let mut client = Client::start(port, &dir.join("ca.pem"));
    client.ask(1, "initialize").await;
    assert_eq!(client.ask(2, "initialize").await["result"], json!({}));
    (client, seen, dir)
}

fn closes(seen: &Seen) -> usize {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|s| **s == ("close".to_string(), "vbn_test".to_string()))
        .count()
}

/// The client stops, by closing stdin or by a signal (SIGHUP: its terminal
/// closed), even with a request in flight: its visit ends at once.
#[tokio::test]
async fn e2e_the_visit_ends_when_the_client_stops() {
    for signal in [None, Some("-TERM"), Some("-HUP"), Some("-INT")] {
        let (client, seen, dir) = opened(&format!("stop{}", signal.unwrap_or_default())).await;
        let Client {
            mut shim,
            mut stdin,
            stdout: _stdout,
        } = client;
        let start = std::time::Instant::now();
        let kept = if let Some(signal) = signal {
            let silent = json!({"jsonrpc": "2.0", "id": 3, "method": "test/silence"});
            stdin
                .write_all(format!("{silent}\n").as_bytes())
                .await
                .unwrap();
            // The signal comes while the request runs.
            while !seen.lock().unwrap().iter().any(|s| s.0 == "silence") {
                assert!(start.elapsed() < std::time::Duration::from_secs(2));
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let pid = shim.id().unwrap().to_string();
            // `status` and `output` start the program when they are called.
            let sent = {
                let _starting = STARTING.lock().unwrap_or_else(|e| e.into_inner());
                Command::new("kill").args([signal, &pid]).status()
            };
            assert!(sent.await.unwrap().success());
            Some(stdin)
        } else {
            drop(stdin);
            None
        };
        let limit = std::time::Duration::from_secs(10);
        let status = tokio::time::timeout(limit, shim.wait()).await;
        assert!(status.expect("the shim stops").unwrap().success());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(closes(&seen), 1);
        drop(kept);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Stdin closes while a call runs, and no signal comes: an answer that
/// comes soon is still written, one that does not is left and the visit
/// ends. It stayed open until the answer, for minutes.
#[tokio::test]
async fn attack_stdin_closed_during_a_call_ends_the_visit() {
    let (client, seen, dir) = opened("eof").await;
    let Client {
        mut shim,
        mut stdin,
        mut stdout,
    } = client;
    let lines = [(3, "tools/call"), (4, "tools/list"), (5, "test/silence")]
        .map(|(id, method)| {
            format!(
                "{}\n",
                json!({"jsonrpc": "2.0", "id": id, "method": method})
            )
        })
        .concat();
    stdin.write_all(lines.as_bytes()).await.unwrap();
    drop(stdin);
    let start = std::time::Instant::now();
    for id in [3, 4] {
        let line = stdout.next_line().await.unwrap().unwrap();
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], id);
    }
    let limit = std::time::Duration::from_secs(20);
    let status = tokio::time::timeout(limit, shim.wait()).await;
    assert!(status.expect("the shim stops").unwrap().success());
    assert!(start.elapsed() < std::time::Duration::from_secs(13));
    assert_eq!(closes(&seen), 1);
    let _ = std::fs::remove_dir_all(dir);
}

/// The network lost the answer: past the limit a request that is no known
/// list may have run, and the client is told so. The tunnel's side, calls
/// and lists, is in `tunnel_e2e_test.rs`.
#[tokio::test]
async fn attack_an_answer_that_never_comes_is_given_up() {
    use vauban_mcp::{session, trust, visit::Door};
    let (port, ca_pem, seen) = bastion(600).await;
    let ca = std::env::temp_dir().join(format!("vauban-mcp-silent-{}.pem", std::process::id()));
    std::fs::write(&ca, ca_pem).unwrap();
    let tls = trust::client_config(&trust::load_ca_file(&ca).unwrap()).unwrap();
    let door = session::Bastion {
        http: trust::http_client(&tls).unwrap(),
        tls,
        url: format!("https://localhost:{port}"),
        origin: format!("localhost:{port}"),
        key: "vbn_test".to_string().into(),
        asset: ASSET.into(),
        justification: "silent bastion".into(),
        direct: true,
        hosts: "/nonexistent".into(),
        answer_within: std::time::Duration::from_millis(300),
    };
    assert!(
        door.open(None).await.is_err(),
        "the first opening is refused"
    );
    let hop = door.open(None).await.unwrap_or_else(|_| panic!("open"));
    // The fake is silent on this method, whatever the message says it is.
    let ask = json!({"jsonrpc": "2.0", "id": 4, "method": "test/silence"});
    let out = door.post(&hop, &ask).await;
    let out: Value = serde_json::from_str(&out.unwrap()).unwrap();
    assert_eq!(out["id"], 4);
    assert_eq!(out["error"]["message"], "vauban_outcome_unknown", "{out}");
    let asked = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.0 == "silence")
        .count();
    assert_eq!(asked, 1);
    let _ = std::fs::remove_file(ca);
}

/// Attack: a gateway answers for a call whose answer was lost. The client
/// reads that it may have run, and the visit goes on.
#[tokio::test]
async fn attack_a_call_a_gateway_answers_for_may_have_run() {
    let (mut client, seen, dir) = opened("gateway").await;
    let out = client.ask(3, "test/gateway").await;
    assert_eq!(out["id"], 3);
    assert_eq!(out["error"]["message"], "vauban_outcome_unknown", "{out}");
    let asked = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.0 == "test/gateway")
        .count();
    assert_eq!(asked, 1, "never sent twice");
    assert_eq!(client.ask(4, "tools/list").await["result"], json!({}));
    let _ = std::fs::remove_dir_all(dir);
}

/// Attack: hop 1 opened a visit this client refuses (another host, another
/// tunnel key than the known one). It is told, and nothing stays open.
#[tokio::test]
async fn attack_a_visit_the_client_refuses_is_ended() {
    use vauban_mcp::{session, trust, visit::Door};
    let (port, ca_pem, seen) = bastion(600).await;
    let dir = tempdir("refused");
    let (ca, hosts) = (dir.join("ca.pem"), dir.join("known_mcp_hosts"));
    std::fs::write(&ca, ca_pem).unwrap();
    let origin = format!("localhost:{port}");
    session::accept_pin(&origin, "SHA256:known", &hosts).unwrap();
    let tls = trust::client_config(&trust::load_ca_file(&ca).unwrap()).unwrap();
    for (asset, direct, why, ended) in [
        (ELSEWHERE, true, "not on --url origin", 1),
        (OTHER_PIN, false, "changed; refusing", 2),
    ] {
        let door = session::Bastion {
            http: trust::http_client(&tls).unwrap(),
            tls: Arc::clone(&tls),
            url: format!("https://localhost:{port}"),
            origin: origin.clone(),
            key: "vbn_test".to_string().into(),
            asset: asset.into(),
            justification: "refused visit".into(),
            direct,
            hosts: hosts.clone(),
            answer_within: std::time::Duration::from_secs(5),
        };
        let refused = door.open(None).await.expect_err("refused");
        assert!(refused.reason.contains(why), "{refused}");
        assert_eq!(closes(&seen), ended);
        // A visit Vauban gave no name to is not ended by a guess.
        let nameless = vauban_mcp::hop::Hop1 {
            url: format!("https://localhost:{port}/mcp"),
            bearer: "vbw_1".to_string().into(),
            transport: "direct".into(),
            tunnel_spki: None,
            lasts: None,
            session_id: None,
        };
        assert_eq!(door.close(&nameless).await, Ok(()));
        assert_eq!(closes(&seen), ended);
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// A line that is no request, or too long, is answered; the next request
/// is served in the same visit.
#[tokio::test]
async fn attack_a_bad_line_ends_neither_the_shim_nor_the_visit() {
    let (mut client, seen, dir) = opened("lines").await;
    client.stdin.write_all(b"\n{oops\n").await.unwrap();
    let out = client.read().await;
    assert_eq!(
        (&out["id"], &out["error"]["code"]),
        (&json!(null), &json!(-32700))
    );
    client.stdin.write_all(b"\"\xff\"\n").await.unwrap();
    assert_eq!(client.read().await["error"]["code"], -32700);
    client
        .send(json!([{"jsonrpc": "2.0", "id": 5, "method": "tools/list"}]))
        .await;
    assert_eq!(client.read().await["error"]["code"], -32600);
    let long = json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call",
        "params": {"x": "y".repeat(1_048_576)}});
    client.send(long).await;
    let out = client.read().await;
    assert_eq!(
        (&out["id"], &out["error"]["code"]),
        (&json!(8), &json!(-32600))
    );
    // A notification gets no line of its own.
    client
        .send(json!({"jsonrpc": "2.0", "method": "notifications/progress"}))
        .await;
    let out = client.ask(9, "tools/call").await;
    assert_eq!(out, json!({"jsonrpc": "2.0", "id": 9, "result": {}}));
    let Client {
        mut shim, stdin, ..
    } = client;
    drop(stdin);
    let end = tokio::time::timeout(std::time::Duration::from_secs(20), shim.wait())
        .await
        .expect("the shim stops")
        .unwrap();
    assert!(end.success(), "{end}");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.iter().filter(|s| s.0 == "open").count(), 2);
    assert_eq!(seen.iter().filter(|s| s.0 == "tools/call").count(), 1);
    let _ = std::fs::remove_dir_all(dir);
}

/// A stdin that cannot be read ends the shim with an error, not a loop.
#[tokio::test]
async fn attack_a_stdin_that_cannot_be_read_ends_the_shim() {
    let (port, ca_pem, seen) = bastion(600).await;
    let dir = tempdir("stdin");
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, ca_pem).unwrap();
    let starting = STARTING.lock().unwrap_or_else(|e| e.into_inner());
    let shim = Command::new(env!("CARGO_BIN_EXE_vauban-mcp"))
        .args(["--url", &format!("https://localhost:{port}")])
        .args(["--asset", ASSET, "--justification", "visit e2e test"])
        .args(["--transport", "direct", "--ca-file"])
        .arg(&ca)
        .env("VAUBAN_API_KEY", "vbn_test")
        // Reading a folder is an error of the system.
        .stdin(std::fs::File::open(&dir).unwrap())
        .kill_on_drop(true)
        .output();
    drop(starting);
    let out = tokio::time::timeout(std::time::Duration::from_secs(20), shim)
        .await
        .expect("the shim stops")
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(seen.lock().unwrap().is_empty(), "no visit was opened");
    let _ = std::fs::remove_dir_all(dir);
}

/// The refusal of an ended visit reaches the request that met it, and
/// there is no visit left to end.
#[tokio::test]
async fn e2e_the_end_of_a_visit_answers_the_request() {
    let (mut client, seen, dir) = opened("ended").await;
    let out = client.ask(7, "test/ended").await;
    assert_eq!(out["id"], 7, "{out}");
    assert_eq!(out["error"]["code"], -32004, "{out}");
    drop(client.stdin);
    assert!(client.shim.wait().await.unwrap().success());
    assert_eq!(closes(&seen), 0);
    let _ = std::fs::remove_dir_all(dir);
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
            ("close", "vbn_test"),
            ("follow", "vbn_test"),
            ("initialize", "vbw_2"),
            ("notifications/initialized", "vbw_2"),
            ("tools/call", "vbw_2"),
        ]
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Attack: a client that comes directly to an asset that wants the tunnel
/// is refused, and its visit does not stay open behind it.
#[tokio::test]
async fn attack_a_visit_refused_for_its_transport_is_not_left_open() {
    let (mut client, seen, dir) = opened("tunnel").await;
    let out = client.ask(3, "test/tunnel").await;
    assert_eq!(
        out["error"]["message"],
        "tunnel_required: this server is only reached through the tunnel: start vauban-mcp with --transport tunnel.",
        "{out}"
    );
    let Client {
        mut shim, stdin, ..
    } = client;
    drop(stdin);
    tokio::time::timeout(std::time::Duration::from_secs(20), shim.wait())
        .await
        .expect("the shim stops")
        .unwrap();
    assert_eq!(closes(&seen), 1);
    let _ = std::fs::remove_dir_all(dir);
}
