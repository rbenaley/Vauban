//! The connections to MCP servers made beside the loop, on real sockets and
//! through the real broker handler; the watchdog's part in keeping one MCP
//! proxy from stopping the others.
#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use crate::mcp_connect::{Asked, CONNECTS_BUSY, MAX_CONNECTS, MAX_CONNECTS_PER_SERVER};
use crate::tcp_resolve::{AddrDecision, connect_within};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Condvar};

fn child(service_key: &str, pid: i32) -> (ChildState, IpcChannel) {
    let (channel, service_side) = IpcChannel::pair().unwrap();
    let state = ChildState {
        pid,
        service_key: service_key.into(),
        channel,
        last_pong: Instant::now(),
        missed_heartbeats: 0,
        heartbeat_seq: 0,
        respawn_count: 0,
        last_respawn: Instant::now(),
        last_stats: None,
        is_draining: false,
        drain_started: None,
        ever_ponged: true,
        fd_passing_socket: None,
    };
    (state, service_side)
}

/// web and the MCP proxy, and their ends of the pipes.
struct Bastion {
    children: HashMap<String, ChildState>,
    web: IpcChannel,
    proxy: IpcChannel,
    fds: std::os::unix::net::UnixStream,
    guards: McpConnectGuards,
}

fn bastion() -> Bastion {
    let (web_state, web) = child("web", 11);
    let (mut proxy_state, proxy) = child("proxy_mcp", 12);
    let (ours, fds) = std::os::unix::net::UnixStream::pair().unwrap();
    proxy_state.fd_passing_socket = Some(ours.into());
    let mcp = crate::config::McpConfig {
        allow_loopback_targets: true,
        ..Default::default()
    };
    Bastion {
        children: HashMap::from([
            ("web".to_string(), web_state),
            ("proxy_mcp".to_string(), proxy_state),
        ]),
        web,
        proxy,
        fds,
        guards: McpConnectGuards::from_config(&mcp, 443),
    }
}

fn asked(request_id: u64, port: u16) -> Asked {
    Asked {
        request_id,
        session_id: format!("connect-{request_id}"),
        host: "127.0.0.1".into(),
        port,
        requester: "web".into(),
        requester_pid: 11,
        proxy_pid: 12,
    }
}

fn answers(channel: &IpcChannel) -> Vec<(u64, bool)> {
    std::iter::from_fn(|| channel.try_recv().ok())
        .map(|m| match m {
            Message::TcpConnectResponse {
                request_id,
                success,
                ..
            } => (request_id, success),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// An address that never answers a handshake: its queue is full. The
/// connections that fill it are kept with it.
struct Silent {
    addr: SocketAddr,
    _held: (TcpListener, Vec<TcpStream>),
}

fn silent() -> Silent {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // A second `listen` shortens the queue.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
    let addr = listener.local_addr().unwrap();
    let mut held = Vec::new();
    while let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
        held.push(s);
        assert!(
            held.len() < 600,
            "this system never leaves a connect waiting"
        );
    }
    Silent {
        addr,
        _held: (listener, held),
    }
}

/// A name with several addresses, the first ones silent: the server is
/// reached, in one time for all of them.
#[test]
fn e2e_a_server_with_a_silent_address_is_reached() {
    let quiet = silent();
    let live = TcpListener::bind("127.0.0.1:0").unwrap();
    let live = live.local_addr().unwrap();
    let began = Instant::now();
    let (_stream, addr) = connect_within(
        &[quiet.addr, quiet.addr, live],
        Duration::from_millis(900),
        |_| AddrDecision::Accept,
    )
    .unwrap();
    assert_eq!(addr, live);
    assert!(began.elapsed() < Duration::from_millis(900));
}

#[test]
fn limit_silent_addresses_share_one_time() {
    let quiet = silent();
    let began = Instant::now();
    let all = connect_within(&[quiet.addr; 5], Duration::from_millis(500), |_| {
        AddrDecision::Accept
    });
    assert!(all.is_err());
    let took = began.elapsed();
    assert!(took >= Duration::from_millis(400), "{took:?}");
    assert!(took < Duration::from_secs(2), "{took:?}");
}

/// Refused addresses take no share, and none is tried.
#[test]
fn attack_a_refused_address_is_not_tried() {
    let bastion = TcpListener::bind("127.0.0.1:0").unwrap();
    bastion.set_nonblocking(true).unwrap();
    let own = bastion.local_addr().unwrap();
    let refused = connect_within(&[own, own], Duration::from_secs(1), |_| {
        AddrDecision::Skip("Access denied".into())
    });
    assert!(refused.unwrap_err().is_access_denied());
    assert!(bastion.accept().is_err(), "nothing reached it");
}

/// Through the real broker handler: a silent MCP server is waited for
/// beside the loop, which serves the others meanwhile.
#[test]
fn e2e_a_silent_mcp_server_does_not_hold_the_loop() {
    let quiet = silent();
    let b = bastion();
    let sid = format!("silent-{}", quiet.addr.port());
    let token = tests::token_for_at(
        "127.0.0.1",
        quiet.addr.port(),
        &sid,
        Service::ProxyMcp,
        "mcp",
    );
    let began = Instant::now();
    handle_tcp_connect_request(
        TcpConnectPayload {
            request_id: 5,
            session_id: sid,
            host: "127.0.0.1".into(),
            port: quiet.addr.port(),
            target_service: Service::ProxyMcp,
            session_token: token,
        },
        &b.children["web"].channel,
        "web",
        &b.children,
        &crate::config::MailerConfig::default(),
        &crate::config::LdapConfig::default(),
        &IacsTunnelGuards::from_config(&crate::config::IacsTunnelSupervisorConfig::default()),
        &b.guards,
    );
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "handed to a thread"
    );
    assert_eq!(b.guards.connects.under_way(), 1);
    assert!(answers(&b.web).is_empty(), "no answer before its end");
    b.guards.connects.settle(&b.children);
    assert_eq!(answers(&b.web), [(5, false)], "and then it is told");
    assert!(began.elapsed() < MCP_CONNECT_TIMEOUT + Duration::from_secs(2));
    assert!(answers(&b.proxy).is_empty());
}

/// The loop's pause ends as soon as a connection is ready.
#[test]
fn a_ready_connection_wakes_the_loop() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let b = bastion();
    let port = server.local_addr().unwrap().port();
    let connects = &b.guards.connects;
    connects
        .start(asked(1, port), Duration::from_secs(5), |_| false)
        .unwrap();
    let began = Instant::now();
    connects.wait(Duration::from_secs(20));
    assert!(began.elapsed() < Duration::from_secs(10));
    connects.finish(&b.children, mcp_connect_budget());
    assert_eq!(answers(&b.web), [(1, true)]);
    assert_eq!(answers(&b.proxy), [(1, true)]);
}

/// Sixty-four at most, sixteen to one server: a silent server leaves places
/// to the others, and every place comes back.
#[test]
fn limit_connections_under_way_are_bounded() {
    let b = bastion();
    let connects = &b.guards.connects;
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let start = |id: usize, port: u16| {
        let gate = Arc::clone(&gate);
        connects.start(asked(id as u64, port), Duration::from_secs(1), move |_| {
            let (open, turn) = &*gate;
            drop(
                turn.wait_while(open.lock().unwrap(), |open| !*open)
                    .unwrap(),
            );
            true
        })
    };
    let servers = MAX_CONNECTS / MAX_CONNECTS_PER_SERVER;
    for server in 0..servers {
        for i in 0..MAX_CONNECTS_PER_SERVER {
            let id = server * MAX_CONNECTS_PER_SERVER + i;
            assert_eq!(start(id, 1000 + server as u16), Ok(()));
        }
        if server == 0 {
            assert_eq!(start(900, 1000), Err(CONNECTS_BUSY), "its share is taken");
        }
    }
    assert_eq!(connects.under_way(), MAX_CONNECTS);
    assert_eq!(start(901, 2000), Err(CONNECTS_BUSY), "every place is taken");
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    connects.settle(&b.children);
    assert_eq!(connects.under_way(), 0);
    let mut told = answers(&b.web);
    told.sort_unstable();
    let all: Vec<_> = (0..MAX_CONNECTS as u64).map(|id| (id, false)).collect();
    assert_eq!(told, all, "each is answered once");
}

/// Many at once: one socket and one word each, for the right request.
#[test]
fn battle_connections_at_once_are_each_handed_over_once() {
    let servers: Vec<_> = (0..4)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let b = bastion();
    let connects = &b.guards.connects;
    for id in 0..40u64 {
        let port = servers[id as usize % 4].local_addr().unwrap().port();
        connects
            .start(asked(id, port), Duration::from_secs(5), |_| false)
            .unwrap();
    }
    while connects.under_way() > 0 {
        connects.wait(Duration::from_millis(5));
        connects.finish(&b.children, mcp_connect_budget());
    }
    connects.finish(&b.children, mcp_connect_budget());
    let words = answers(&b.proxy);
    for _ in &words {
        shared::ipc::recv_fd(b.fds.as_raw_fd()).unwrap();
    }
    let mut ids: Vec<_> = words.iter().map(|(id, ok)| (*id, *ok)).collect();
    ids.sort_unstable();
    assert_eq!(ids, (0..40).map(|id| (id, true)).collect::<Vec<_>>());
    assert_eq!(answers(&b.web).len(), 40);
}

/// The proxy was restarted while its connection was opened: the new one gets
/// no socket of the visit of another life.
#[test]
fn attack_a_connection_of_a_former_proxy_reaches_no_one() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let mut b = bastion();
    let connects = b.guards.connects.clone();
    connects
        .start(asked(3, port), Duration::from_secs(5), |_| false)
        .unwrap();
    b.children.get_mut("proxy_mcp").unwrap().pid = 99;
    connects.settle(&b.children);
    assert!(answers(&b.web).is_empty());
    assert!(answers(&b.proxy).is_empty());
    b.fds.set_nonblocking(true).unwrap();
    assert!(shared::ipc::recv_fd(b.fds.as_raw_fd()).is_err());
}

/// Two connects of one visit at once: each that arrives counts as reached.
#[test]
fn two_connects_at_once_are_both_counted_as_reached() {
    let mut budget = McpConnectBudget::default();
    let now = Instant::now();
    assert!(budget.admit("v", now) && budget.admit("v", now));
    budget.reached("v");
    budget.reached("v");
    for _ in 0..MCP_FAILED_CONNECTS_PER_MINUTE {
        assert!(budget.admit("v", now), "none of the two was a failure");
    }
    assert!(!budget.admit("v", now));
}

/// An MCP proxy busy opening connections writes its requests before its
/// Pong: it is alive.
#[test]
fn a_proxy_that_asks_before_it_answers_is_not_judged_dead() {
    let (mut state, proxy) = child("proxy_mcp", 12);
    let ask = |id| Message::RecordingFileRequest {
        request_id: id,
        session_id: "busy".into(),
        relative_path: "2026/12/busy/session.mcp.jsonl".into(),
        read_only: false,
    };
    proxy.send(&ask(1)).unwrap();
    let busy = std::thread::spawn(move || {
        assert!(matches!(
            proxy.recv().unwrap(),
            Message::Control(ControlMessage::Ping { .. })
        ));
        std::thread::sleep(Duration::from_millis(200));
        proxy.send(&ask(2)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let stats = ServiceStats::default();
        let pong = Message::Control(ControlMessage::Pong { seq: 1, stats });
        proxy.send(&pong).unwrap();
        proxy
    });
    let mut deferred = Vec::new();
    send_heartbeat("proxy_mcp", &mut state, &mut deferred);
    busy.join().unwrap();
    assert_eq!(state.missed_heartbeats, 0);
    assert_eq!(deferred.len(), 2, "and its requests are kept");
}

/// The heartbeat of the other services is read as before: their first
/// message ends the wait, and one without a Pong counts as missed.
#[test]
fn the_heartbeat_of_the_other_services_is_read_once() {
    for key in ["proxy_ssh", "proxy_rdp", "proxy_db", "proxy_iacs", "web"] {
        let (mut state, side) = child(key, 12);
        let ask = Message::RecordingFileRequest {
            request_id: 1,
            session_id: "s".into(),
            relative_path: "2026/12/s/session.cast".into(),
            read_only: false,
        };
        side.send(&ask).unwrap();
        let mut deferred = Vec::new();
        let began = Instant::now();
        send_heartbeat(key, &mut state, &mut deferred);
        assert!(began.elapsed() < PONG_WITHIN / 2, "{key}");
        assert_eq!((state.missed_heartbeats, deferred.len()), (1, 1), "{key}");
    }
}

/// A proxy that writes without end and never answers does not hold the loop.
#[test]
fn attack_a_proxy_that_never_stops_writing_does_not_hold_the_loop() {
    let (mut state, proxy) = child("proxy_mcp", 12);
    let flood = std::thread::spawn(move || {
        let word = Message::Control(ControlMessage::Ping { seq: 0 });
        while proxy.send(&word).is_ok() {}
    });
    let began = Instant::now();
    send_heartbeat("proxy_mcp", &mut state, &mut Vec::new());
    assert!(began.elapsed() < PONG_WITHIN + Duration::from_secs(1));
    assert_eq!(state.missed_heartbeats, 1);
    drop(state);
    flood.join().unwrap();
}

/// A stopped MCP proxy is not pinged, and asks for no restart of the group
/// it shares with web, SSH, RDP and SQL.
#[test]
fn a_stopped_mcp_proxy_restarts_no_one() {
    let (mut stopped, proxy) = child("proxy_mcp", 0);
    stopped.missed_heartbeats = 9;
    let (ssh, ssh_side) = child("proxy_ssh", 13);
    let mut children = HashMap::from([
        ("proxy_mcp".to_string(), stopped),
        ("proxy_ssh".to_string(), ssh),
    ]);
    send_heartbeats(&mut children, &mut Vec::new());
    assert!(proxy.try_recv().is_err(), "not pinged");
    assert!(ssh_side.try_recv().is_ok(), "the others are");
    let stopped = children.get_mut("proxy_mcp").unwrap();
    assert_eq!(stopped.missed_heartbeats, 9);
    assert!(mcp_watchdog::left_alone("proxy_mcp", stopped, 3, 10));
}

/// Past the hourly limit a proxy that answers no more is stopped alone.
#[test]
fn limit_a_proxy_that_never_answers_is_stopped_alone() {
    let mut process = std::process::Command::new("cat")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let (mut state, _proxy) = child("proxy_mcp", process.id() as i32);
    state.respawn_count = 3;
    let left = |key: &str, state: &mut ChildState| mcp_watchdog::left_alone(key, state, 3, 3);
    assert!(!left("proxy_mcp", &mut state), "it answers");
    state.missed_heartbeats = 3;
    state.respawn_count = 2;
    assert!(
        !left("proxy_mcp", &mut state),
        "restarted, within the limit"
    );
    state.respawn_count = 3;
    assert!(!left("web", &mut state), "a rule of the MCP proxy only");
    assert!(process.try_wait().unwrap().is_none());
    assert!(left("proxy_mcp", &mut state));
    assert_eq!(state.pid, 0);
    assert!(!process.wait().unwrap().success(), "stopped by a signal");
}

/// The directory of a tunnel identity, and its two files.
fn identity_dir() -> (tempfile::TempDir, String, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let tls = dir.path().join("server.crt").display().to_string();
    let (crt, key) = mcp_identity_paths(&tls);
    (dir, tls, crt, key)
}

/// A key cut or overwritten is replaced: the pin sent to web is the one of
/// the key the proxy gets.
#[test]
fn a_damaged_tunnel_key_is_replaced() {
    let (_dir, tls, _, key) = identity_dir();
    let mut before = ensure_mcp_tunnel_identity(&tls).unwrap().spki_sha256;
    let half = std::fs::read(&key).unwrap();
    for damaged in [&b""[..], &b"not a key"[..], &[0xff, 0xfe][..], &half[..40]] {
        std::fs::write(&key, damaged).unwrap();
        let after = ensure_mcp_tunnel_identity(&tls).unwrap();
        assert_ne!(after.spki_sha256, before);
        let pair = rcgen::KeyPair::from_pem(after.key_pem.as_str()).unwrap();
        assert!(cert_is_of_key(&after.cert_der, &pair));
        assert_eq!(
            ensure_mcp_tunnel_identity(&tls).unwrap().spki_sha256,
            after.spki_sha256,
            "and then kept"
        );
        before = after.spki_sha256;
    }
}

/// A certificate missing, damaged or of another key is signed again with the
/// key on disk: the pin does not change.
#[test]
fn a_damaged_tunnel_certificate_keeps_the_key() {
    let (_dir, tls, crt, _) = identity_dir();
    let (_other_dir, other_tls, other_crt, _) = identity_dir();
    ensure_mcp_tunnel_identity(&other_tls).unwrap();
    let first = ensure_mcp_tunnel_identity(&tls).unwrap().spki_sha256;
    let other = std::fs::read(other_crt).unwrap();
    for damaged in [&b""[..], &b"-----BEGIN"[..], &[0xff][..], &other[..]] {
        std::fs::write(&crt, damaged).unwrap();
        assert_eq!(ensure_mcp_tunnel_identity(&tls).unwrap().spki_sha256, first);
    }
    std::fs::remove_file(&crt).unwrap();
    assert_eq!(ensure_mcp_tunnel_identity(&tls).unwrap().spki_sha256, first);
}

/// A key that is there and cannot be read is no damaged key: nothing is
/// written over it.
#[test]
fn a_tunnel_key_that_cannot_be_read_stays_an_error() {
    let (_dir, tls, _, key) = identity_dir();
    std::fs::create_dir(&key).unwrap();
    assert!(ensure_mcp_tunnel_identity(&tls).is_err());
    assert!(std::path::Path::new(&key).is_dir());
}
