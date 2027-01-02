//! What the sshd of the SFTP listener accepts and refuses.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sftp_support;

use russh::ChannelMsg;
use russh::keys::PrivateKeyWithHashAlg;
use sftp_support::*;
use shared::messages::{Message, SftpCloseCause};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use vauban_proxy_ssh::sftp::server::SSH_SERVER_ID;

/// Wait for the answer to a channel request: `Some(true)` success,
/// `Some(false)` failure, `None` when the channel ends first.
async fn request_outcome(channel: &mut russh::Channel<russh::client::Msg>) -> Option<bool> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), channel.wait()).await {
            Ok(Some(ChannelMsg::Success)) => return Some(true),
            Ok(Some(ChannelMsg::Failure)) => return Some(false),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return None,
        }
    }
}

/// Bytes of banner a new TCP connection reads. Zero when the listener
/// resets it: depending on timing the reset shows at `connect` or at
/// the first read.
async fn banner_len(addr: std::net::SocketAddr) -> usize {
    let Ok(mut socket) = TcpStream::connect(addr).await else {
        return 0;
    };
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    }
}

// ---------------------------------------------------------------------
// Address filter
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_unknown_address_gets_no_banner() {
    // No mandate was issued to this address.
    let bench = Bench::start_with(2, Duration::from_secs(30), false).await;
    // A reset, at the connect or at the first read: never a byte of SSH.
    assert_eq!(
        banner_len(bench.addr).await,
        0,
        "no banner for an unknown address"
    );
    for _ in 0..200 {
        if bench.listener.resets() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(bench.listener.resets(), 1);
    assert_eq!(bench.listener.admitted(), 0);
    assert!(bench.backend.calls().is_empty(), "nothing behind was asked");
    // The client is told nothing, and the operator can read it.
    let from = Some(bench.addr.ip());
    assert_eq!(refused(&bench), [("unknown_address".into(), from)]);
    // Once for all those of a minute.
    assert_eq!(banner_len(bench.addr).await, 0);
    assert_eq!(refused(&bench).len(), 1);
}

/// The reason of each refusal in the audit log, with its address.
fn refused(bench: &Bench) -> Vec<(String, Option<std::net::IpAddr>)> {
    let audited = bench.backend.recordings.lock().unwrap();
    let reason = |m: &Message| match m {
        Message::AuditEvent {
            event_type: shared::messages::AuditEventType::MandateRefused,
            source_ip,
            details,
            timestamp,
            ..
        } => {
            assert!(*timestamp > 1_700_000_000_000, "in milliseconds");
            let said: serde_json::Value = serde_json::from_str(details).unwrap();
            assert_eq!(
                (&said["listener"], &said["count"]),
                (&"sftp".into(), &1.into())
            );
            Some((said["reason"].as_str().unwrap().to_string(), *source_ip))
        }
        _ => None,
    };
    audited.iter().filter_map(reason).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_is_answered_once_its_mandate_is_announced_and_until_it_is_revoked() {
    let bench = Bench::start_with(2, Duration::from_secs(30), false).await;
    assert_eq!(banner_len(bench.addr).await, 0);
    bench.announce("m1");
    assert!(banner_len(bench.addr).await > 0);
    bench.listener.revoke_mandate("m1");
    assert_eq!(banner_len(bench.addr).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_banner_discloses_no_library_or_version() {
    let bench = Bench::start().await;
    let mut socket = TcpStream::connect(bench.addr).await.expect("tcp connect");
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf))
        .await
        .expect("banner in time")
        .expect("read");
    let received = String::from_utf8_lossy(&buf[..n]).to_string();
    let line = received.lines().next().unwrap_or_default();
    assert_eq!(line, "SSH-2.0-Vauban");
    assert_eq!(SSH_SERVER_ID, "SSH-2.0-Vauban");
    let lower = received.to_lowercase();
    for word in ["russh", "openssh", "rust", "0.", "1."] {
        assert!(
            !lower.contains(word),
            "banner discloses `{word}`: {received:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_fifth_unauthenticated_connection_of_an_address_is_reset() {
    let bench = Bench::start().await;
    // Four connections that say nothing after the banner.
    let mut held = Vec::new();
    for _ in 0..4 {
        let mut socket = TcpStream::connect(bench.addr).await.unwrap();
        let mut buf = [0u8; 32];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        held.push(socket);
    }
    assert_eq!(bench.listener.admitted(), 4);
    assert_eq!(banner_len(bench.addr).await, 0, "the fifth gets no banner");
    let mut buf = [0u8; 32];
    assert_eq!(bench.listener.resets(), 1);
    // A place freed is a place again.
    drop(held.pop());
    for _ in 0..200 {
        if bench.listener.admitted() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(bench.listener.admitted(), 3);
    let mut again = TcpStream::connect(bench.addr).await.unwrap();
    assert!(again.read(&mut buf).await.unwrap() > 0);
}

// ---------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mandate_secret_opens_the_sftp_subsystem() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let (_client, sftp) = bench.sftp(&secret).await;
    assert!(sftp.metadata("/").await.is_ok());
    assert_eq!(bench.listener.connections(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_publickey_auth_is_rejected() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let _secret = bench.backend.issue("m1", &target);
    let mut client = bench.connect().await;
    let key = PrivateKeyWithHashAlg::new(Arc::new(fresh_key()), None);
    let outcome = client.authenticate_publickey("vauban", key).await;
    assert!(!matches!(outcome, Ok(r) if r.success()));
    assert!(bench.backend.calls().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_none_and_keyboard_interactive_are_rejected() {
    let bench = Bench::start().await;
    let mut client = bench.connect().await;
    let outcome = client.authenticate_none("vauban").await;
    assert!(!matches!(outcome, Ok(r) if r.success()));

    let mut client = bench.connect().await;
    let outcome = client
        .authenticate_keyboard_interactive_start("vauban", None::<String>)
        .await;
    assert!(
        !matches!(
            outcome,
            Ok(russh::client::KeyboardInteractiveAuthResponse::Success)
        ),
        "keyboard-interactive must not authenticate"
    );
    assert!(bench.backend.calls().is_empty());
}

/// OpenSSH, WinSCP and FileZilla ask "none" first, to learn which
/// methods the server offers, then send the password. The probe is
/// refused and must not use up the one password attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn none_probe_then_the_secret_is_accepted() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let mut client = bench.connect().await;
    let probe = client.authenticate_none("vauban").await;
    assert!(!matches!(probe, Ok(r) if r.success()));
    let outcome = client
        .authenticate_password("vauban", secret.as_str())
        .await
        .expect("the connection survives the probe");
    assert!(outcome.success(), "the secret is accepted after the probe");
    assert_eq!(bench.backend.opened().len(), 1);
}

/// The probe does not buy a second password attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_none_probe_does_not_grant_a_second_password_attempt() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let mut client = bench.connect().await;
    let _ = client.authenticate_none("vauban").await;
    let unknown = format!("vbs_{}", "1".repeat(64));
    let first = client
        .authenticate_password("vauban", unknown.as_str())
        .await;
    assert!(!matches!(first, Ok(r) if r.success()));
    let second = client
        .authenticate_password("vauban", secret.as_str())
        .await;
    assert!(!matches!(second, Ok(r) if r.success()), "no second attempt");
    assert!(bench.backend.opened().is_empty());
    assert_eq!(bench.backend.count("resolve"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_wrong_username_is_rejected_like_wrong_secret() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);

    // A valid secret under another user name.
    let mut client = bench.connect().await;
    let wrong_user = client.authenticate_password("root", secret.as_str()).await;
    assert_eq!(
        bench.backend.count("resolve"),
        0,
        "vauban-access is not asked"
    );

    // The right user name with a secret no mandate has.
    let mut client = bench.connect().await;
    let unknown = format!("vbs_{}", "0".repeat(64));
    let wrong_secret = client
        .authenticate_password("vauban", unknown.as_str())
        .await;
    assert_eq!(bench.backend.count("resolve"), 1);

    // The client reads the same thing in both cases.
    let seen = |outcome: &Result<russh::client::AuthResult, russh::Error>| match outcome {
        Ok(result) => result.success(),
        Err(_) => false,
    };
    assert!(!seen(&wrong_user));
    assert!(!seen(&wrong_secret));
    assert_eq!(
        std::mem::discriminant(&wrong_user),
        std::mem::discriminant(&wrong_secret)
    );
    assert!(bench.backend.opened().is_empty());
    let from = Some(bench.addr.ip());
    assert_eq!(refused(&bench), [("secret_refused".into(), from)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_without_the_shape_of_a_secret_is_refused_before_any_lookup() {
    let bench = Bench::start().await;
    for password in [
        "",
        "password",
        "vbs_",
        "vbn_0000",
        &format!("VBS_{}", "0".repeat(64)),
    ] {
        let mut client = bench.connect().await;
        let outcome = client.authenticate_password("vauban", password).await;
        assert!(!matches!(outcome, Ok(r) if r.success()), "{password:?}");
    }
    assert_eq!(bench.backend.count("resolve"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_second_password_attempt_is_rejected() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let mut client = bench.connect().await;
    let unknown = format!("vbs_{}", "1".repeat(64));
    let first = client
        .authenticate_password("vauban", unknown.as_str())
        .await;
    assert!(!matches!(first, Ok(r) if r.success()));
    // The right secret now, on the same connection: one attempt only.
    let second = client
        .authenticate_password("vauban", secret.as_str())
        .await;
    assert!(!matches!(second, Ok(r) if r.success()), "no second attempt");
    assert!(bench.backend.opened().is_empty());
    assert_eq!(
        bench.backend.count("resolve"),
        1,
        "the second secret was not looked up"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_third_connection_of_a_mandate_is_rejected() {
    let bench = Bench::start_with(2, Duration::from_secs(30), true).await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let _first = bench.login(&secret).await;
    let _second = bench.login(&secret).await;

    let mut third = bench.connect().await;
    let outcome = third.authenticate_password("vauban", secret.as_str()).await;
    assert!(!matches!(outcome, Ok(r) if r.success()));
    assert_eq!(bench.listener.connections(), 2);
    let (_, cause) = bench.backend.wait_closed().await;
    assert_eq!(cause, SftpCloseCause::BoundExceeded);
    // The refused attempt reached neither the broker nor the target.
    assert_eq!(bench.backend.count("broker_connect"), 2);
    assert_eq!(bench.backend.count("authenticate"), 2);

    // Another mandate is not affected.
    let other = bench.backend.issue("m2", &target);
    let _fourth = bench.login(&other).await;
    assert_eq!(bench.listener.connections(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_place_of_the_mandate_is_freed_when_a_connection_ends() {
    let bench = Bench::start_with(1, Duration::from_secs(30), true).await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let first = bench.login(&secret).await;
    first
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .ok();
    bench.backend.wait_closed().await;
    let _second = bench.login(&secret).await;
    assert_eq!(bench.listener.connections(), 1);
}

// ---------------------------------------------------------------------
// Channels and requests
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_shell_exec_and_forward_are_rejected() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let client = bench.login(&secret).await;

    let mut channel = client
        .channel_open_session()
        .await
        .expect("session channel");
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    assert_eq!(request_outcome(&mut channel).await, Some(false), "pty");
    channel.request_shell(true).await.unwrap();
    assert_eq!(request_outcome(&mut channel).await, Some(false), "shell");
    channel.exec(true, "id").await.unwrap();
    assert_eq!(request_outcome(&mut channel).await, Some(false), "exec");
    channel
        .set_env(true, "LD_PRELOAD", "/tmp/x.so")
        .await
        .unwrap();
    assert_eq!(request_outcome(&mut channel).await, Some(false), "env");
    channel.agent_forward(true).await.unwrap();
    assert_eq!(request_outcome(&mut channel).await, Some(false), "agent");
    channel
        .request_x11(true, false, "MIT-MAGIC-COOKIE-1", "00", 0)
        .await
        .unwrap();
    assert_eq!(request_outcome(&mut channel).await, Some(false), "x11");

    // No channel type but `session`.
    assert!(
        client
            .channel_open_direct_tcpip(
                target.addr.ip().to_string(),
                u32::from(target.addr.port()),
                "127.0.0.1",
                1
            )
            .await
            .is_err(),
        "direct-tcpip"
    );
    assert!(
        client
            .channel_open_direct_streamlocal("/var/run/docker.sock")
            .await
            .is_err(),
        "direct-streamlocal"
    );
    assert!(
        client.channel_open_x11("127.0.0.1", 6000).await.is_err(),
        "x11 channel"
    );
    // No listening port on the bastion.
    assert!(
        client.tcpip_forward("0.0.0.0", 0).await.is_err(),
        "tcpip-forward"
    );

    // The target never heard of any of it.
    assert_eq!(target.state.shell_requests.load(Ordering::SeqCst), 0);
    assert_eq!(target.state.exec_requests.load(Ordering::SeqCst), 0);
    assert_eq!(target.state.pty_requests.load(Ordering::SeqCst), 0);
    assert_eq!(target.state.sftp_channels.load(Ordering::SeqCst), 0);

    // The connection is still good for what it is for.
    let channel = client.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let sftp = russh_sftp::client::SftpSession::new(channel.into_stream())
        .await
        .unwrap();
    assert!(sftp.metadata("/").await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_other_subsystem_is_rejected() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let client = bench.login(&secret).await;
    for name in ["netconf", "SFTP", "sftp ", "sftp-server", "", "shell"] {
        let mut channel = client
            .channel_open_session()
            .await
            .expect("session channel");
        channel.request_subsystem(true, name).await.unwrap();
        assert_eq!(request_outcome(&mut channel).await, Some(false), "{name:?}");
    }
    assert_eq!(target.state.sftp_channels.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_channel_before_authentication() {
    let bench = Bench::start().await;
    let client = bench.connect().await;
    let opened = tokio::time::timeout(Duration::from_secs(5), client.channel_open_session()).await;
    assert!(
        !matches!(opened, Ok(Ok(_))),
        "a channel before authentication"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_channels_per_connection_are_bounded() {
    use vauban_proxy_ssh::sftp::server::MAX_SFTP_CHANNELS_PER_CONNECTION;
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let client = bench.login(&secret).await;
    let mut held = Vec::new();
    for _ in 0..MAX_SFTP_CHANNELS_PER_CONNECTION {
        let mut channel = client.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "sftp").await.unwrap();
        assert_eq!(request_outcome(&mut channel).await, Some(true));
        held.push(channel);
    }
    let mut extra = client.channel_open_session().await.unwrap();
    extra.request_subsystem(true, "sftp").await.unwrap();
    assert_eq!(request_outcome(&mut extra).await, Some(false));
    assert_eq!(
        target.state.sftp_channels.load(Ordering::SeqCst),
        MAX_SFTP_CHANNELS_PER_CONNECTION
    );
}

// ---------------------------------------------------------------------
// Invariants on the source
// ---------------------------------------------------------------------

const SERVER_SRC: &str = include_str!("../src/sftp/server.rs");

#[test]
fn listener_opens_no_socket_by_itself() {
    // The listener accepts on an inherited socket and receives the
    // socket to the target from the supervisor. It never binds and
    // never connects.
    for file in [
        SERVER_SRC,
        include_str!("../src/sftp/address_book.rs"),
        include_str!("../src/sftp/gate.rs"),
        include_str!("../src/sftp/registry.rs"),
        include_str!("../src/sftp/journal.rs"),
        include_str!("../src/sftp/tracker.rs"),
        include_str!("../src/sftp/wire.rs"),
        include_str!("../src/sftp/content_hash.rs"),
    ] {
        for forbidden in [
            "TcpListener::bind",
            "TcpStream::connect",
            "client::connect(",
            "UdpSocket",
            "DirectFallback::Allowed",
        ] {
            assert!(!file.contains(forbidden), "`{forbidden}` in src/sftp");
        }
    }
}

#[test]
fn server_configuration_is_password_only_with_one_attempt() {
    assert!(SERVER_SRC.contains("methods: MethodSet::from(&[MethodKind::Password][..])"));
    // The SSH layer lets through the "none" probe every client sends
    // and one password; the handler bounds passwords to one.
    assert!(SERVER_SRC.contains("max_auth_attempts: MAX_AUTH_REQUESTS"));
    assert_eq!(vauban_proxy_ssh::sftp::server::MAX_AUTH_REQUESTS, 2);
    assert!(SERVER_SRC.contains("self.attempts > limits::MAX_AUTH_ATTEMPTS"));
    assert_eq!(shared::sftp_mandate::limits::MAX_AUTH_ATTEMPTS, 1);
    assert_eq!(
        shared::sftp_mandate::limits::AUTH_TIMEOUT,
        Duration::from_secs(30)
    );
    // The same short list as the IACS sshd.
    for algorithm in [
        "russh::kex::MLKEM768X25519_SHA256",
        "russh::kex::CURVE25519",
        "russh::cipher::AES_256_GCM",
        "russh::compression::NONE",
        "russh::keys::Algorithm::Ed25519",
    ] {
        assert!(SERVER_SRC.contains(algorithm), "{algorithm}");
    }
    for absent in ["CHACHA20", "AES_256_CTR", "DH_G14", "ZLIB"] {
        assert!(!SERVER_SRC.contains(absent), "{absent}");
    }
}

#[test]
fn the_secret_is_hashed_and_never_logged_or_stored() {
    // The password reaches one function, which hashes it. No log macro
    // of the file names it, and no structure keeps it.
    let body = SERVER_SRC
        .split("async fn auth_password(")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("auth_password body");
    assert!(body.contains("hash_secret(password)"));
    let code: String = body
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        code.matches("password").count(),
        2,
        "the parameter and its hashing"
    );
    for line in SERVER_SRC.lines() {
        let logs = ["info!(", "warn!(", "debug!(", "error!("]
            .iter()
            .any(|m| line.contains(m));
        assert!(!(logs && line.contains("password")), "{line}");
        assert!(!(logs && line.contains("secret")), "{line}");
    }
    for def in [
        "struct SftpHandler {",
        "struct Connection {",
        "struct Established {",
    ] {
        let fields = SERVER_SRC
            .split(def)
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .unwrap_or_else(|| panic!("{def}"));
        for forbidden in ["secret", "password", "hash"] {
            assert!(!fields.contains(forbidden), "`{forbidden}` kept in `{def}`");
        }
    }
}

#[test]
fn open_steps_are_in_the_pinned_order() {
    let body = SERVER_SRC
        .split("async fn open(&mut self, secret_hash: [u8; 32])")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("open body");
    let position = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("{needle}"));
    let steps = [
        position("backend.resolve("),
        position("registry.register("),
        position("backend.broker_connect("),
        position("backend.lease_journal("),
        position("backend.authenticate("),
        position("authenticated.store(true"),
        position("Message::SftpSessionOpened"),
    ];
    assert!(steps.is_sorted(), "{steps:?}");
}

#[test]
fn unknown_address_is_refused_before_the_handshake() {
    let body = SERVER_SRC
        .split("pub async fn serve(")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("serve body");
    let filter = body.find("if !self.permits(ip)").expect("address filter");
    let handshake = body.find("handle_stream(").expect("handshake");
    assert!(filter < handshake);
    // The refusal is a TCP reset: the listener asks for it through the
    // helper both mandate listeners share, which sets `SO_LINGER`.
    assert!(SERVER_SRC.contains("shared::mandate_listener::reset_on_close(fd)"));
    let shared_src = include_str!("../../shared/src/mandate_listener.rs");
    let helper = shared_src
        .split("pub fn reset_on_close(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("reset_on_close body");
    assert!(helper.contains("libc::SO_LINGER"));
    assert!(helper.contains("l_linger: 0"));
}

/// What a recent OpenSSH negotiates with the listener. Run by hand:
/// `cargo test -p vauban-proxy-ssh --test sftp_server_handshake_test --
/// --ignored openssh`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the OpenSSH client; run by hand"]
async fn openssh_client_negotiates_the_short_list() {
    let bench = Bench::start().await;
    let port = bench.addr.port().to_string();
    let output = tokio::task::spawn_blocking(move || {
        let mut ssh = std::process::Command::new("ssh");
        ssh.args(["-vv", "-F", "/dev/null", "-p", &port]);
        for option in [
            "BatchMode=yes",
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "PreferredAuthentications=none",
            "ConnectTimeout=5",
        ] {
            ssh.args(["-o", option]);
        }
        ssh.arg("vauban@127.0.0.1").output()
    })
    .await
    .expect("join")
    .expect("run ssh");
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("remote software version Vauban"), "{log}");
    assert!(
        log.contains("kex: server->client cipher: aes256-gcm@openssh.com")
            && log.contains("kex: client->server cipher: aes256-gcm@openssh.com"),
        "{log}"
    );
    assert!(log.contains("compression: none"), "{log}");
    assert!(
        log.contains("kex: host key algorithm: ssh-ed25519"),
        "{log}"
    );
    assert!(
        log.contains("Authentications that can continue: password"),
        "{log}"
    );
}

/// The OpenSSH `sftp` command, as a user types it: default options,
/// the secret given at the password prompt, one `ls`.
///
/// Runs wherever the `sftp` binary exists and is skipped elsewhere. The
/// password is handed over by an askpass helper, since there is no
/// terminal here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_sftp_command_logs_in_with_the_secret_and_lists_a_directory() {
    use std::os::unix::fs::PermissionsExt;
    if std::process::Command::new("sftp")
        .arg("-V")
        .output()
        .is_err()
        && !std::path::Path::new("/usr/bin/sftp").exists()
    {
        // No sftp binary on this host: nothing to run.
        return;
    }
    let bench = Bench::start().await;
    let target = spawn_target().await;
    target.state.put("/hello.txt", b"hello");
    let secret = bench.backend.issue("m1", &target);
    let port = bench.addr.port().to_string();

    let dir = std::env::temp_dir().join(format!("vauban-sftp-askpass-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let askpass = dir.join("askpass.sh");
    // The helper prints the secret it finds in its environment: the
    // secret is not written to the file.
    std::fs::write(
        &askpass,
        "#!/bin/sh\nprintf '%s\\n' \"$VAUBAN_TEST_SECRET\"\n",
    )
    .expect("askpass");
    std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).expect("chmod");

    let askpass_path = askpass.clone();
    let output = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut sftp = std::process::Command::new("sftp");
        sftp.args(["-F", "/dev/null", "-P", &port]);
        for option in [
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "IdentityAgent=none",
            "ConnectTimeout=10",
            "NumberOfPasswordPrompts=1",
        ] {
            sftp.args(["-o", option]);
        }
        sftp.arg("vauban@127.0.0.1")
            .env("SSH_ASKPASS", &askpass_path)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("VAUBAN_TEST_SECRET", &secret)
            .env_remove("DISPLAY")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = sftp.spawn().expect("run sftp");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(b"ls /\nbye\n")
            .expect("commands");
        child.wait_with_output().expect("sftp output")
    })
    .await
    .expect("join");
    let _ = std::fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "sftp failed\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("hello.txt"),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(!stderr.contains("Too many authentication"), "{stderr}");
    assert_eq!(bench.backend.opened().len(), 1);
}
