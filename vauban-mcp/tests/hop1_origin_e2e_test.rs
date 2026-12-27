//! The shim against a fake bastion that answers hop 1 with a hop-2 URL
//! on another host. The shim refuses and the stored pin is unchanged.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use secrecy::SecretString;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use vauban_mcp::{hop, session, tofu};

const FAKE_SPKI: &str = "SHA256:attackerattackerattackerattackerattacker000=";

struct FakeBastion {
    url: String,
    root: reqwest::Certificate,
}

/// `hop2_url = None` answers with the bastion's own origin.
async fn fake_bastion(hop2_url: Option<&'static str>) -> FakeBastion {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = cert.der().to_vec();
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(der.clone())],
        key_der,
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hop2_url: Arc<str> = hop2_url
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://LOCALHOST.:{port}/mcp"))
        .into();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let hop2_url = Arc::clone(&hop2_url);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(move |_req| {
                    let hop2_url = Arc::clone(&hop2_url);
                    async move {
                        let body = serde_json::json!({
                            "url": hop2_url.as_ref(),
                            "bearer": "vbw_fake",
                            "transport": "tunnel",
                            "tunnel_spki": FAKE_SPKI,
                        })
                        .to_string();
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::from(body),
                        )))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    FakeBastion {
        url: format!("https://localhost:{port}"),
        root: reqwest::Certificate::from_der(&der).unwrap(),
    }
}

fn client(root: reqwest::Certificate) -> reqwest::Client {
    reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(root)
        .build()
        .unwrap()
}

#[tokio::test]
async fn attack_fake_bastion_host_substitution_is_refused_and_pin_kept() {
    let bastion = fake_bastion(Some("https://evil.example/mcp")).await;
    let dir = std::env::temp_dir().join(format!("vauban-mcp-e2e-{}", std::process::id()));
    let hosts = dir.join("known_mcp_hosts");
    let origin = tofu::origin_key(&bastion.url).unwrap();
    session::accept_pin(
        &origin,
        "SHA256:goodgoodgoodgoodgoodgoodgoodgoodgoodgood000=",
        &hosts,
    )
    .unwrap();
    let before = std::fs::read_to_string(&hosts).unwrap();

    let http = client(bastion.root);
    let key = SecretString::from("vbn_test".to_string());
    let err = hop::open_session(&http, &bastion.url, &key, "asset", "justification ok", None)
        .await
        .expect_err("a hop-2 url on another host must be refused");
    assert!(err.reason.contains("not on --url origin"), "{err}");
    assert_eq!(std::fs::read_to_string(&hosts).unwrap(), before);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn same_origin_hop1_in_another_case_is_accepted() {
    let bastion = fake_bastion(None).await;
    let http = client(bastion.root);
    let key = SecretString::from("vbn_test".to_string());
    let hop = hop::open_session(&http, &bastion.url, &key, "asset", "justification ok", None)
        .await
        .unwrap();
    assert_eq!(
        tofu::origin_key(&hop.url).unwrap(),
        tofu::origin_key(&bastion.url).unwrap()
    );
}

#[tokio::test]
async fn attack_fake_bastion_port_substitution_is_refused() {
    let bastion = fake_bastion(Some("https://localhost:1/mcp")).await;
    let http = client(bastion.root);
    let key = SecretString::from("vbn_test".to_string());
    assert!(
        hop::open_session(&http, &bastion.url, &key, "asset", "justification ok", None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn attack_plain_http_cli_url_is_refused_before_any_request() {
    let http = reqwest::Client::new();
    let key = SecretString::from("vbn_test".to_string());
    let err = hop::open_session(
        &http,
        "http://127.0.0.1:9",
        &key,
        "asset",
        "justification ok",
        None,
    )
    .await
    .expect_err("http:// must be refused");
    assert!(err.reason.contains("refused"), "{err}");
}

fn legacy_store(name: &str, line: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("vauban-mcp-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let hosts = dir.join("known_mcp_hosts");
    std::fs::write(&hosts, line).unwrap();
    (dir, hosts)
}

/// A 0.9.45 file keyed the pin by bare host. The same pin from the same
/// bastion moves to `localhost:<port>`; the old line is gone.
#[tokio::test]
async fn legacy_host_line_migrates_to_the_origin_on_the_same_pin() {
    let bastion = fake_bastion(None).await;
    let (dir, hosts) = legacy_store("migrate", &format!("localhost {FAKE_SPKI}\n"));
    let origin = tofu::origin_key(&bastion.url).unwrap();
    let http = client(bastion.root);
    let key = SecretString::from("vbn_test".to_string());
    let hop = hop::open_session(&http, &bastion.url, &key, "asset", "justification ok", None)
        .await
        .unwrap();
    let tls = vauban_mcp::trust::client_config(&[]).expect("tls");
    let outcome = session::post_tunnel(&hop, &origin, "{}", &hosts, &tls).await;
    if let Err(e) = &outcome {
        assert!(
            !e.text.contains("refusing"),
            "the pin must be accepted: {e:?}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(&hosts).unwrap(),
        format!("{origin} {FAKE_SPKI}\n")
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn attack_legacy_host_line_refuses_a_different_pin_end_to_end() {
    let bastion = fake_bastion(None).await;
    let before = "localhost SHA256:goodgoodgoodgoodgoodgoodgoodgoodgoodgood000=\n";
    let (dir, hosts) = legacy_store("legacy-attack", before);
    let origin = tofu::origin_key(&bastion.url).unwrap();
    let http = client(bastion.root);
    let key = SecretString::from("vbn_test".to_string());
    let hop = hop::open_session(&http, &bastion.url, &key, "asset", "justification ok", None)
        .await
        .unwrap();
    let tls = vauban_mcp::trust::client_config(&[]).expect("tls");
    let err = session::post_tunnel(&hop, &origin, "{}", &hosts, &tls)
        .await
        .expect_err("a pin that differs from the legacy line must be refused");
    assert!(err.text.contains("legacy line `localhost`"), "{err:?}");
    assert!(!err.maybe_sent);
    assert_eq!(std::fs::read_to_string(&hosts).unwrap(), before);
    let _ = std::fs::remove_dir_all(dir);
}

/// A server that reads the whole request, counts it, then hangs up or
/// redirects.
async fn counting_server(
    redirect: Option<String>,
) -> (FakeBastion, Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.cert.der().to_vec();
    let key = rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![der.clone().into()], key)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut got = Vec::new();
            let mut chunk = [0u8; 4096];
            while !got.ends_with(b"END") {
                match tls.read(&mut chunk).await {
                    Ok(n) if n > 0 => got.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(to) = &redirect {
                let head = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nlocation: {to}\r\ncontent-length: 0\r\n\r\n"
                );
                let _ = tls.write_all(head.as_bytes()).await;
            }
            let _ = tls.shutdown().await;
        }
    });
    let bastion = FakeBastion {
        url: format!("https://localhost:{port}/mcp"),
        root: reqwest::Certificate::from_der(&der).unwrap(),
    };
    (bastion, seen)
}

fn hop_to(url: &str) -> hop::Hop1 {
    hop::Hop1 {
        url: url.into(),
        bearer: SecretString::from("vbw_test".to_string()),
        transport: "direct".into(),
        tunnel_spki: None,
        lasts: None,
        session_id: None,
    }
}

/// The server read the call and the connection fell before its answer:
/// the call is not posted again and the agent is told it may have run.
#[tokio::test]
async fn attack_a_connection_cut_after_the_call_never_runs_it_twice() {
    use std::sync::atomic::Ordering;
    let (server, seen) = counting_server(None).await;
    let http = client(server.root);
    let hop = hop_to(&server.url);
    let call = serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call"});
    let post = || session::post_direct(&http, &hop, "{} END");
    let out = vauban_mcp::relay::relay(&call, true, post).await.unwrap();
    let out: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(out["id"], 9);
    assert_eq!(out["error"]["message"], "vauban_outcome_unknown");
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    // A list changes nothing: it is asked once more.
    let list = serde_json::json!({"jsonrpc": "2.0", "id": 10, "method": "tools/list"});
    assert!(vauban_mcp::relay::relay(&list, true, post).await.is_err());
    assert_eq!(seen.load(Ordering::SeqCst), 3);
}

/// The shim's client follows no redirect and speaks no plain HTTP: the
/// ticket and the call never leave for another address.
#[tokio::test]
async fn attack_a_redirect_never_carries_the_call_elsewhere() {
    use std::sync::atomic::Ordering;
    let (other, elsewhere) = counting_server(None).await;
    let (server, seen) = counting_server(Some(other.url.clone())).await;
    let mut tls = (*vauban_mcp::trust::client_config(&[]).unwrap()).clone();
    tls.dangerous()
        .set_certificate_verifier(Arc::new(AnyCertificate));
    let http = vauban_mcp::trust::http_client(&tls).unwrap();
    let hop = hop_to(&server.url);
    let answer = session::post_direct(&http, &hop, "{} END").await;
    assert_eq!(answer, Ok(String::new()));
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(elsewhere.load(Ordering::SeqCst), 0);
    let plain = session::post_direct(&http, &hop_to("http://127.0.0.1:9/mcp"), "{}").await;
    assert!(!plain.unwrap_err().maybe_sent);
}

/// Test only: both fake servers have a certificate of their own.
#[derive(Debug)]
struct AnyCertificate;

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
