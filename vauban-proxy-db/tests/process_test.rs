//! The real binary, started the way the supervisor starts it: real
//! pipes, a real listening socket, a real host key descriptor. The
//! test plays the supervisor, vauban-access and vauban-web on the
//! other end of each pipe.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shared::ipc::{IpcChannel, poll_readable};
use shared::messages::{
    AccessRequest, AccessResponse, ControlMessage, DbCloseCause, DbMandateAddress,
    DbTransportResolution, Message,
};
use shared::session_token::{SESSION_TOKEN_VERIFYING_KEY_ENV, TokenIssuerKey};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The other end of every pipe of the proxy, and the proxy itself.
struct Stage {
    child: Child,
    supervisor: IpcChannel,
    access: IpcChannel,
    web: IpcChannel,
    /// The supervisor end of the descriptor-passing socket.
    #[allow(dead_code)]
    fd_socket: std::os::fd::OwnedFd,
    addr: SocketAddr,
    dir: std::path::PathBuf,
}

/// What the stage hands to the proxy, beyond the three required pipes.
struct Options {
    ca_expected: bool,
    with_listener: bool,
}

impl Stage {
    fn start(options: Options) -> Self {
        let (supervisor, sup_child) = IpcChannel::pair().unwrap();
        let (access, access_child) = IpcChannel::pair().unwrap();
        let (web, web_child) = IpcChannel::pair().unwrap();
        let (fd_socket, fd_socket_child) = shared::ipc::socketpair_for_fd_passing().unwrap();

        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();

        let dir = std::env::temp_dir().join(format!(
            "vauban-db-process-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let host_key =
            shared::sshd_host_key::prepare_host_key_fd(&dir.join("host_ed25519")).unwrap();

        let verifying = TokenIssuerKey::generate()
            .unwrap()
            .verifying_key()
            .to_base64();

        let mut inherited: Vec<RawFd> = vec![
            sup_child.read_fd(),
            sup_child.write_fd(),
            access_child.read_fd(),
            access_child.write_fd(),
            web_child.read_fd(),
            web_child.write_fd(),
            host_key.as_raw_fd(),
            fd_socket_child.as_raw_fd(),
        ];
        let mut command = Command::new(env!("CARGO_BIN_EXE_vauban-proxy-db"));
        command
            .env_clear()
            .env("VAUBAN_IPC_READ", sup_child.read_fd().to_string())
            .env("VAUBAN_IPC_WRITE", sup_child.write_fd().to_string())
            .env("VAUBAN_ACCESS_IPC_READ", access_child.read_fd().to_string())
            .env(
                "VAUBAN_ACCESS_IPC_WRITE",
                access_child.write_fd().to_string(),
            )
            .env("VAUBAN_WEB_IPC_READ", web_child.read_fd().to_string())
            .env("VAUBAN_WEB_IPC_WRITE", web_child.write_fd().to_string())
            .env("VAUBAN_DB_HOST_KEY_FD", host_key.as_raw_fd().to_string())
            .env(
                "VAUBAN_FD_PASSING_SOCKET",
                fd_socket_child.as_raw_fd().to_string(),
            )
            .env(
                "VAUBAN_DB_CA_BUNDLE_EXPECTED",
                options.ca_expected.to_string(),
            )
            .env("VAUBAN_DB_MAX_TRANSPORTS_PER_MANDATE", "2")
            .env("VAUBAN_DB_TRANSPORT_IDLE_MINUTES", "30")
            .env(SESSION_TOKEN_VERIFYING_KEY_ENV, verifying)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if options.with_listener {
            command.env("VAUBAN_DB_LISTENER_FD", socket.as_raw_fd().to_string());
            inherited.push(socket.as_raw_fd());
        }
        // The supervisor clears FD_CLOEXEC on what a child inherits;
        // so does this stage, after the fork and before the exec.
        // SAFETY: only `fcntl` is called, which is async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                for fd in &inherited {
                    let flags = libc::fcntl(*fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(*fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = command.spawn().expect("start vauban-proxy-db");
        // The child has its copies; the ends meant for it are closed
        // here, so that its exit is seen as the end of each pipe.
        drop((
            sup_child,
            access_child,
            web_child,
            host_key,
            socket,
            fd_socket_child,
        ));
        Self {
            child,
            supervisor,
            access,
            web,
            fd_socket,
            addr,
            dir,
        }
    }

    /// The next message on a pipe, within `within`.
    fn next(channel: &IpcChannel, within: Duration) -> Option<Message> {
        let ready = poll_readable(&[channel.read_fd()], within.as_millis() as i32).ok()?;
        if ready.is_empty() {
            return None;
        }
        channel.recv().ok()
    }

    /// Answer what the proxy asks at boot, in the order it must ask:
    /// first that the transports of a previous instance be closed,
    /// then the address list.
    fn answer_address_list(&self, entries: Vec<DbMandateAddress>) {
        match Self::next(&self.access, Duration::from_secs(20)) {
            Some(Message::AccessRequest {
                request_id,
                request: AccessRequest::CloseOrphanDbTransports,
            }) => self
                .access
                .send(&Message::AccessResponse {
                    request_id,
                    response: AccessResponse::DbOrphanTransportsClosed { closed: 0 },
                })
                .unwrap(),
            other => panic!("expected the orphan closure request first, got {other:?}"),
        }
        match Self::next(&self.access, Duration::from_secs(20)) {
            Some(Message::AccessRequest {
                request_id,
                request: AccessRequest::ListDbMandateAddresses,
            }) => self
                .access
                .send(&Message::AccessResponse {
                    request_id,
                    response: AccessResponse::DbMandateAddresses { entries },
                })
                .unwrap(),
            other => panic!("expected the address list request, got {other:?}"),
        }
    }

    fn expect_ready(&self, ready: bool) {
        match Self::next(&self.web, Duration::from_secs(20)) {
            Some(Message::DbProxyReady { ready: said }) => assert_eq!(said, ready),
            other => panic!("expected DbProxyReady({ready}), got {other:?}"),
        }
    }

    /// Wait for the process to exit and return its code and its log.
    fn exit(mut self, within: Duration) -> (Option<i32>, String) {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                let output = self.child.wait_with_output().unwrap();
                let _ = std::fs::remove_dir_all(&self.dir);
                let mut log = String::from_utf8_lossy(&output.stdout).to_string();
                log.push_str(&String::from_utf8_lossy(&output.stderr));
                return (status.code(), log);
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = std::fs::remove_dir_all(&self.dir);
                panic!("vauban-proxy-db did not exit in time");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn banner(addr: SocketAddr) -> usize {
    use std::io::Read;
    let Ok(mut socket) = std::net::TcpStream::connect(addr) else {
        return 0;
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 64];
    socket.read(&mut buf).unwrap_or(0)
}

/// Boot, one round trip on each pipe, and a clean stop.
///
/// - vauban-access: the proxy asks for the addresses of the live
///   mandates and says nothing to vauban-web before it has them;
/// - vauban-web: "ready" after the list, an announcement applied,
///   "not ready" at the stop;
/// - the supervisor: a heartbeat answered with its sequence number,
///   then a shutdown obeyed.
#[test]
fn the_binary_boots_talks_on_each_pipe_and_stops() {
    let stage = Stage::start(Options {
        ca_expected: false,
        with_listener: true,
    });

    // Not ready yet: the list was not answered. Nothing is announced
    // to vauban-web, and the listener answers nobody.
    assert!(
        Stage::next(&stage.web, Duration::from_millis(700)).is_none(),
        "nothing is said to vauban-web before the address list is read"
    );
    stage.answer_address_list(vec![DbMandateAddress {
        mandate_uuid: "m-boot".into(),
        ip: "127.0.0.1".into(),
        window_ends_at: unix_now() + 600,
    }]);
    stage.expect_ready(true);

    // The address read at boot is answered.
    assert!(banner(stage.addr) > 0, "the listed address gets a banner");

    // A revocation from vauban-web closes the listener to it again.
    stage
        .web
        .send(&Message::DbMandateRevoke {
            mandate_uuid: "m-boot".into(),
        })
        .unwrap();
    let mut closed = false;
    for _ in 0..100 {
        if banner(stage.addr) == 0 {
            closed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(closed, "the revoked address gets no banner");
    // And an announcement opens it.
    stage
        .web
        .send(&Message::DbMandateAnnounce {
            mandate_uuid: "m-new".into(),
            ip: "127.0.0.1".into(),
            window_ends_at: unix_now() + 600,
        })
        .unwrap();
    let mut open = false;
    for _ in 0..100 {
        if banner(stage.addr) > 0 {
            open = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(open, "the announced address gets a banner");

    // Heartbeat: answered with the same sequence number.
    stage
        .supervisor
        .send(&Message::Control(ControlMessage::Ping { seq: 41 }))
        .unwrap();
    match Stage::next(&stage.supervisor, Duration::from_secs(10)) {
        Some(Message::Control(ControlMessage::Pong { seq, stats })) => {
            assert_eq!(seq, 41);
            assert_eq!(stats.active_connections, 0);
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    // Stop: vauban-web is told, then the process exits cleanly.
    stage
        .supervisor
        .send(&Message::Control(ControlMessage::Shutdown))
        .unwrap();
    stage.expect_ready(false);
    let (code, log) = stage.exit(Duration::from_secs(20));
    assert_eq!(code, Some(0), "{log}");
    assert!(
        log.contains("addresses of the live mandates loaded"),
        "{log}"
    );
    // The verifying key is in the environment of the process and
    // nowhere in what it writes.
    assert!(!log.contains("VAUBAN_SESSION_TOKEN"), "{log}");
}

/// A real client against the real binary: the secret goes to
/// vauban-access as a hash, the transport is reported opened, and its
/// end is recorded with vauban-access and reported to vauban-web.
#[test]
fn a_transport_of_the_real_binary_is_resolved_reported_and_closed() {
    let stage = Stage::start(Options {
        ca_expected: false,
        with_listener: true,
    });
    stage.answer_address_list(vec![DbMandateAddress {
        mandate_uuid: "m-1".into(),
        ip: "127.0.0.1".into(),
        window_ends_at: unix_now() + 600,
    }]);
    stage.expect_ready(true);

    let secret = shared::db_mandate::format_secret(&[7u8; 32]);
    let expected_hash = shared::db_mandate::hash_secret(&secret).unwrap().to_bytes();
    let addr = stage.addr;
    let access = Arc::new(stage.access);
    let web = Arc::new(stage.web);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        struct Trust;
        impl russh::client::Handler for Trust {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }
        // vauban-access, played on its pipe: resolve, then close.
        let access_side = Arc::clone(&access);
        let played = tokio::task::spawn_blocking(move || {
            let mut seen = Vec::new();
            for _ in 0..2 {
                match Stage::next(&access_side, Duration::from_secs(20)) {
                    Some(Message::AccessRequest {
                        request_id,
                        request,
                    }) => {
                        let response = match &request {
                            AccessRequest::ResolveDbTransport { .. } => {
                                AccessResponse::DbTransportResolved(Box::new(
                                    DbTransportResolution {
                                        mandate_uuid: "m-1".into(),
                                        transport_id: "t-real".into(),
                                        user_uuid: "u-1".into(),
                                        asset_uuid: "a-1".into(),
                                        protocol: "postgres".into(),
                                        transport_deadline: None,
                                    },
                                ))
                            }
                            AccessRequest::CloseDbTransport { .. } => {
                                AccessResponse::DbTransportClosed { closed: true }
                            }
                            other => panic!("unexpected request {other:?}"),
                        };
                        access_side
                            .send(&Message::AccessResponse {
                                request_id,
                                response,
                            })
                            .unwrap();
                        seen.push(request);
                    }
                    other => panic!("expected a request, got {other:?}"),
                }
            }
            seen
        });

        let config = Arc::new(russh::client::Config::default());
        let mut client = russh::client::connect(config, addr, Trust).await.unwrap();
        let outcome = client
            .authenticate_password("vauban", secret.as_str())
            .await
            .unwrap();
        assert!(outcome.success());
        client
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await
            .unwrap();

        let seen = played.await.unwrap();
        match &seen[0] {
            AccessRequest::ResolveDbTransport {
                secret_hash,
                peer_ip,
            } => {
                assert_eq!(*secret_hash, expected_hash);
                assert_eq!(peer_ip, "127.0.0.1");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            &seen[1],
            AccessRequest::CloseDbTransport { transport_id, cause: DbCloseCause::ClientClosed }
                if transport_id == "t-real"
        ));
    });

    // vauban-web was told both ends of the life of the transport.
    match Stage::next(&web, Duration::from_secs(10)) {
        Some(Message::DbTransportOpened {
            transport_id,
            mandate_uuid,
        }) => assert_eq!(
            (transport_id.as_str(), mandate_uuid.as_str()),
            ("t-real", "m-1")
        ),
        other => panic!("expected DbTransportOpened, got {other:?}"),
    }
    match Stage::next(&web, Duration::from_secs(10)) {
        Some(Message::DbTransportClosed {
            transport_id,
            cause,
            ..
        }) => {
            assert_eq!(transport_id, "t-real");
            assert_eq!(cause, DbCloseCause::ClientClosed);
        }
        other => panic!("expected DbTransportClosed, got {other:?}"),
    }

    stage
        .supervisor
        .send(&Message::Control(ControlMessage::Shutdown))
        .unwrap();
    let mut child = stage.child;
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the process did not stop");
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = std::fs::remove_dir_all(&stage.dir);
    assert_eq!(status.code(), Some(0));
}

/// The supervisor waits five seconds for a child it asked to stop,
/// then kills it. A tunnel that is open at that moment, held by a
/// client that does not hang up, and a vauban-access that has
/// stopped answering (it is stopping too) must not keep the process
/// past that: it leaves on its own, cleanly, well inside the wait.
#[test]
fn a_shutdown_with_an_open_tunnel_leaves_before_the_supervisor_kills() {
    let stage = Stage::start(Options {
        ca_expected: false,
        with_listener: true,
    });
    stage.answer_address_list(vec![DbMandateAddress {
        mandate_uuid: "m-1".into(),
        ip: "127.0.0.1".into(),
        window_ends_at: unix_now() + 600,
    }]);
    stage.expect_ready(true);

    let secret = shared::db_mandate::format_secret(&[9u8; 32]);
    let addr = stage.addr;
    let access = Arc::new(stage.access);
    let supervisor = stage.supervisor;
    let mut child = stage.child;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (code, elapsed) = runtime.block_on(async {
        struct Trust;
        impl russh::client::Handler for Trust {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }
        // vauban-access answers the resolution, then nothing more.
        let access_side = Arc::clone(&access);
        let resolved = tokio::task::spawn_blocking(move || {
            match Stage::next(&access_side, Duration::from_secs(20)) {
                Some(Message::AccessRequest { request_id, .. }) => access_side
                    .send(&Message::AccessResponse {
                        request_id,
                        response: AccessResponse::DbTransportResolved(Box::new(
                            DbTransportResolution {
                                mandate_uuid: "m-1".into(),
                                transport_id: "t-open".into(),
                                user_uuid: "u-1".into(),
                                asset_uuid: "a-1".into(),
                                protocol: "postgres".into(),
                                transport_deadline: None,
                            },
                        )),
                    })
                    .unwrap(),
                other => panic!("expected the resolution request, got {other:?}"),
            }
        });
        let config = Arc::new(russh::client::Config::default());
        let mut client = russh::client::connect(config, addr, Trust).await.unwrap();
        let outcome = client
            .authenticate_password("vauban", secret.as_str())
            .await
            .unwrap();
        assert!(outcome.success());
        resolved.await.unwrap();

        // The tunnel is open and stays open. Stop.
        let asked = Instant::now();
        supervisor
            .send(&Message::Control(ControlMessage::Shutdown))
            .unwrap();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if asked.elapsed() > Duration::from_secs(15) {
                let _ = child.kill();
                panic!("the process did not stop");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        drop(client);
        (status.code(), asked.elapsed())
    });
    let _ = std::fs::remove_dir_all(&stage.dir);
    assert_eq!(code, Some(0));
    assert!(
        elapsed < Duration::from_secs(4),
        "left after {elapsed:?}: the supervisor kills at five seconds"
    );
}

/// Without its listener the process refuses to start, and says which
/// descriptor is missing. It does not wait, and binds nothing itself.
/// The supervisor says a socket was passed and none was: the pairing
/// of descriptors and answers is lost. The binary tells vauban-web it
/// is not ready any more and ends in error, to be started anew.
#[test]
fn attack_success_without_descriptor_stops_the_binary_in_error() {
    let stage = Stage::start(Options {
        ca_expected: false,
        with_listener: true,
    });
    stage.answer_address_list(Vec::new());
    stage.expect_ready(true);

    stage
        .supervisor
        .send(&Message::TcpConnectResponse {
            request_id: 7,
            session_id: "s-none".into(),
            success: true,
            error: None,
        })
        .unwrap();
    stage.expect_ready(false);
    let (code, log) = stage.exit(Duration::from_secs(20));
    assert_ne!(code, Some(0), "{log}");
    assert!(log.contains("out of step"), "{log}");
}

/// A refusal nobody waits for changes nothing: the binary goes on.
#[test]
fn a_stray_refusal_from_the_broker_is_ignored() {
    let stage = Stage::start(Options {
        ca_expected: false,
        with_listener: true,
    });
    stage.answer_address_list(Vec::new());
    stage.expect_ready(true);
    stage
        .supervisor
        .send(&Message::TcpConnectResponse {
            request_id: 7,
            session_id: "s-none".into(),
            success: false,
            error: Some("Access denied".into()),
        })
        .unwrap();
    stage
        .supervisor
        .send(&Message::Control(ControlMessage::Ping { seq: 5 }))
        .unwrap();
    match Stage::next(&stage.supervisor, Duration::from_secs(10)) {
        Some(Message::Control(ControlMessage::Pong { seq, .. })) => assert_eq!(seq, 5),
        other => panic!("expected Pong, got {other:?}"),
    }
    stage
        .supervisor
        .send(&Message::Control(ControlMessage::Shutdown))
        .unwrap();
    stage.expect_ready(false);
    let (code, log) = stage.exit(Duration::from_secs(20));
    assert_eq!(code, Some(0), "{log}");
}

#[test]
fn attack_binary_without_its_listener_refuses_to_start() {
    let stage = Stage::start(Options {
        ca_expected: false,
        with_listener: false,
    });
    let (code, log) = stage.exit(Duration::from_secs(20));
    assert_ne!(code, Some(0));
    assert!(log.contains("VAUBAN_DB_LISTENER_FD"), "{log}");
}

/// A CA bundle that is configured and was not handed over stops the
/// boot: the process does not start on the public roots alone.
#[test]
fn attack_binary_with_an_expected_ca_bundle_and_none_refuses_to_start() {
    let stage = Stage::start(Options {
        ca_expected: true,
        with_listener: true,
    });
    let (code, log) = stage.exit(Duration::from_secs(20));
    assert_ne!(code, Some(0));
    assert!(log.contains("operator CA bundle is configured"), "{log}");
    assert!(log.contains("public roots"), "{log}");
}
