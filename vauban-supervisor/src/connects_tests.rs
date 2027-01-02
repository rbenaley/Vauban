//! The connections to MCP servers made beside the loop, on real sockets and
//! through the real broker handler; the watchdog's part in keeping one MCP
//! proxy from stopping the others.
#![allow(clippy::unwrap_used, clippy::panic)]

use super::tests::send_heartbeat;
use super::*;
use crate::connects::{
    Asked, CONNECTS_BUSY, Connects, MAX_CONNECTS, MAX_CONNECTS_PER_SERVER, MAX_LOOKUPS,
};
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
    guards: ConnectGuards,
}

fn bastion() -> Bastion {
    let (web_state, web) = child("web", 11);
    let (mut proxy_state, proxy) = child("proxy_mcp", 12);
    let (ours, fds) = std::os::unix::net::UnixStream::pair().unwrap();
    proxy_state.fd_passing_socket = Some(ours.into());
    Bastion {
        children: HashMap::from([
            ("web".to_string(), web_state),
            ("proxy_mcp".to_string(), proxy_state),
        ]),
        web,
        proxy,
        fds,
        guards: tests::guards(true),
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
        target: "proxy_mcp",
        target_pid: 12,
        answer: crate::connects::Answer::Tcp,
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
        .start_now(asked(1, port), Duration::from_secs(5), |_| false)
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
        connects.start_now(asked(id as u64, port), Duration::from_secs(1), move |_| {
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
            .start_now(asked(id, port), Duration::from_secs(5), |_| false)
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
        .start_now(asked(3, port), Duration::from_secs(5), |_| false)
        .unwrap();
    b.children.get_mut("proxy_mcp").unwrap().pid = 99;
    connects.settle(&b.children);
    assert!(answers(&b.web).is_empty());
    assert!(answers(&b.proxy).is_empty());
    b.fds.set_nonblocking(true).unwrap();
    assert!(shared::ipc::recv_fd(b.fds.as_raw_fd()).is_err());
}

/// The same with web, which asked for the connection: the new one is not
/// answered for a request it never made, and the proxy gets no socket nobody
/// waits for.
#[test]
fn attack_a_connection_of_a_former_web_reaches_no_one() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let mut b = bastion();
    let connects = b.guards.connects.clone();
    connects
        .start_now(asked(4, port), Duration::from_secs(5), |_| false)
        .unwrap();
    b.children.get_mut("web").unwrap().pid = 98;
    connects.settle(&b.children);
    assert!(answers(&b.web).is_empty());
    assert!(answers(&b.proxy).is_empty());
    b.fds.set_nonblocking(true).unwrap();
    assert!(shared::ipc::recv_fd(b.fds.as_raw_fd()).is_err());
}

/// The proxy asks for itself (a connection it opens again): it gets its
/// socket and one word, and web hears nothing.
#[test]
fn a_proxy_that_asks_for_itself_is_told_once() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let b = bastion();
    let connects = b.guards.connects.clone();
    let own = Asked {
        requester: "proxy_mcp".into(),
        requester_pid: 12,
        ..asked(5, port)
    };
    connects
        .start_now(own, Duration::from_secs(5), |_| false)
        .unwrap();
    connects.settle(&b.children);
    assert_eq!(answers(&b.proxy), [(5, true)]);
    assert!(answers(&b.web).is_empty());
    assert!(shared::ipc::recv_fd(b.fds.as_raw_fd()).is_ok());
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

/// Any service that asks for something before it answers is alive, and every
/// one of them has the same time: together, not one after the other.
#[test]
fn attack_a_busy_service_is_not_judged_dead() {
    let keys = ["proxy_ssh", "proxy_rdp", "proxy_db", "proxy_iacs", "web"];
    let mut children = HashMap::new();
    let mut busy = Vec::new();
    for key in keys {
        let (state, side) = child(key, 12);
        children.insert(key.to_string(), state);
        busy.push(std::thread::spawn(move || {
            let ask = Message::RecordingFileRequest {
                request_id: 1,
                session_id: "s".into(),
                relative_path: "2026/12/s/session.cast".into(),
                read_only: false,
            };
            side.send(&ask).unwrap();
            let _ = side.recv().unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let stats = ServiceStats::default();
            let pong = Message::Control(ControlMessage::Pong { seq: 1, stats });
            side.send(&pong).unwrap();
            side
        }));
    }
    let mut deferred = Vec::new();
    let began = Instant::now();
    send_heartbeats(&mut children, &mut deferred);
    assert!(began.elapsed() < Duration::from_millis(1200), "at once");
    let _sides: Vec<_> = busy.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(deferred.len(), keys.len());
    assert!(deferred.iter().all(|(_, pid, _)| *pid == 12));
    assert!(children.values().all(|c| c.missed_heartbeats == 0));
}

/// A silent service holds the loop once; the next Pings wait for it a moment
/// only, and its late Pong still counts.
#[test]
fn limit_a_silent_service_holds_the_loop_once() {
    let (mut state, side) = child("vault", 12);
    let began = Instant::now();
    send_heartbeat("vault", &mut state, &mut Vec::new());
    assert!(began.elapsed() >= PONG_WITHIN - Duration::from_millis(100));
    let began = Instant::now();
    send_heartbeat("vault", &mut state, &mut Vec::new());
    assert!(began.elapsed() < PONG_WITHIN / 2);
    assert_eq!(state.missed_heartbeats, 2);
    let stats = ServiceStats::default();
    side.send(&Message::Control(ControlMessage::Pong { seq: 2, stats }))
        .unwrap();
    send_heartbeat("vault", &mut state, &mut Vec::new());
    assert_eq!(state.missed_heartbeats, 0);
}

/// A request read from a process that left is not answered to the one that
/// took its place: its numbers are its own.
#[test]
fn attack_a_request_of_a_former_process_is_not_answered_to_the_next() {
    let b = bastion();
    let dir = tempfile::tempdir().unwrap();
    let ask = |request_id| Message::RecordingFileRequest {
        request_id,
        session_id: "s".into(),
        relative_path: "nowhere".into(),
        read_only: true,
    };
    let config = SupervisorConfig::load_from_dir_with_env(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config"),
        crate::config::Environment::Development,
    )
    .unwrap();
    process_service_messages(
        &b.children,
        dir.path().to_str().unwrap(),
        "",
        &config.mailer,
        &config.auth.ldaps,
        &config.auth.kerberos,
        &config.server.tls,
        &b.guards,
        vec![("web".into(), 10, ask(1)), ("web".into(), 11, ask(2))],
    );
    let answered: Vec<u64> = std::iter::from_fn(|| b.web.try_recv().ok())
        .map(|m| match m {
            Message::RecordingFileResponse { request_id, .. } => request_id,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(answered, [2]);
}

/// Two members of a group that left together, and a service nobody is linked
/// to: each is restarted once.
#[test]
fn a_group_is_restarted_once() {
    let left = |keys: &[&str]| restarted_together(keys.iter().map(|k| k.to_string()).collect());
    let group = left(&["web"]);
    assert!(group.contains(&"proxy_ssh") && !group.contains(&"vault"));
    assert_eq!(left(&["web", "proxy_ssh", "proxy_rdp", "web"]), group);
    assert_eq!(left(&["access", "vault", "access"]), ["access", "vault"]);
    assert!(left(&[]).is_empty());
}

/// A service that could not read its pipe names the other end: both get a new
/// pipe, so both are restarted, even before their first heartbeat.
#[test]
fn an_unreadable_pipe_restarts_both_of_its_ends() {
    use shared::pipe_store::exit_code_for_lost_pipe;
    let (mut access, _side) = child("access", 0);
    access.ever_ponged = false;
    let config = SupervisorConfig::load_from_dir_with_env(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config"),
        crate::config::Environment::Development,
    )
    .unwrap();
    let mut pending = Vec::new();
    apply_respawn_policy(
        "access",
        Some(exit_code_for_lost_pipe(Service::Auth)),
        &mut access,
        &config,
        &HashMap::new(),
        3,
        &mut pending,
        -1,
        None,
        None,
    );
    let restart = |key: &str| Restart {
        key: key.to_string(),
        counted: true,
    };
    assert_eq!(pending, [restart("access"), restart("auth")]);
}

/// What `service` asks for when it leaves with `exit_code`.
fn left_with(service: &str, exit_code: i32) -> Vec<(String, bool)> {
    let (mut state, _side) = child(service, 0);
    let config = SupervisorConfig::load_from_dir_with_env(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config"),
        crate::config::Environment::Development,
    )
    .unwrap();
    let mut pending = Vec::new();
    apply_respawn_policy(
        service,
        Some(exit_code),
        &mut state,
        &config,
        &HashMap::new(),
        3,
        &mut pending,
        -1,
        None,
        None,
    );
    pending.into_iter().map(|r| (r.key, r.counted)).collect()
}

/// SECURITY: the exit code is the word of the service that leaves. It takes
/// along only a service it has a pipe with, and the restarts of the vault, the
/// access control, the audit and the web are not used up by it.
#[test]
fn forged_exit_codes_restart_no_stranger_and_cost_the_core_nothing() {
    use shared::pipe_store::exit_code_for_lost_pipe;
    let mut named = 0;
    for from in ["proxy_ssh", "proxy_rdp", "proxy_db", "proxy_mcp", "web"] {
        for to in [
            Service::Web,
            Service::Auth,
            Service::Access,
            Service::Vault,
            Service::Audit,
            Service::Mailer,
            Service::ProxyIacs,
        ] {
            let linked = TOPOLOGY.iter().any(|c| {
                let me = service_key_to_service(from).unwrap();
                (c.from, c.to) == (me, to) || (c.from, c.to) == (to, me)
            });
            let asked = left_with(from, exit_code_for_lost_pipe(to));
            let peer = asked.iter().find(|(key, _)| key == service_to_key(to));
            if from == service_to_key(to) {
                continue;
            }
            assert_eq!(peer.is_some(), linked, "{from} names {to:?}");
            named += usize::from(linked);
            if let Some((_, counted)) = peer {
                let core = !matches!(to, Service::ProxyIacs | Service::Mailer);
                assert_eq!(*counted, !core, "{from} names {to:?}");
                // The web is spared too when a proxy is the other end.
                assert!(asked.contains(&(from.to_string(), core || from != "web")));
            }
        }
    }
    assert!(named >= 12, "{named}");
    // The other way: a core service left for what a proxy wrote to it.
    for (from, peer) in [
        ("access", Service::ProxySsh),
        ("vault", Service::ProxyRdp),
        ("audit", Service::ProxyDb),
        ("access", Service::Web),
    ] {
        let asked = left_with(from, exit_code_for_lost_pipe(peer));
        assert!(asked.contains(&(from.to_string(), false)), "{asked:?}");
        assert!(asked.contains(&(service_to_key(peer).to_string(), true)));
    }
}

/// SECURITY: a proxy writes what nobody can read, again and again. It is the
/// one that ends stopped; the access control always comes back.
#[test]
fn attack_bad_frames_never_exhaust_the_restarts_of_access() {
    let (access, _a) = child("access", 0);
    let (proxy, _p) = child("proxy_rdp", 0);
    let mut children = HashMap::from([
        ("access".to_string(), access),
        ("proxy_rdp".to_string(), proxy),
    ]);
    let mut stopped = false;
    for _ in 0..50 {
        let mut asked = Vec::new();
        ask_restart(&mut asked, "access", false);
        ask_restart(&mut asked, "proxy_rdp", true);
        let (kept, over) = watchdog::within_their_limit(&mut children, asked, 10);
        assert!(kept.iter().any(|r| r.key == "access"), "always restarted");
        stopped = over == ["proxy_rdp"];
        for restart in kept.iter().filter(|r| r.counted) {
            children.get_mut(&restart.key).unwrap().respawn_count += 1;
        }
    }
    assert!(stopped, "the proxy stays off");
    assert_eq!(children["access"].respawn_count, 0);
    assert_eq!(children["proxy_rdp"].respawn_count, 10);
}

/// SECURITY: a service asks without end while it is waited for, reads none of
/// the answers, and gives no Pong. What is kept of it is bounded, and the
/// answers wait once, not once each.
#[test]
fn attack_a_flood_read_with_the_heartbeat_does_not_hold_the_loop() {
    let mut b = bastion();
    let (ours, mut theirs) = supervised_pair().unwrap();
    theirs.limit_sends(Duration::from_millis(20)).unwrap();
    b.children.get_mut("proxy_mcp").unwrap().channel = ours;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let over = std::sync::Arc::clone(&stop);
    let flood = std::thread::spawn(move || {
        let forged = Message::TcpConnectRequest {
            request_id: 1,
            session_id: "s".repeat(64),
            host: "127.0.0.1".into(),
            port: 22,
            target_service: Service::ProxyMcp,
            session_token: vec![0; 64],
        };
        while !over.load(Ordering::SeqCst) {
            let _ = theirs.send(&forged);
        }
        theirs
    });
    let mut deferred = Vec::new();
    let began = Instant::now();
    send_heartbeats(&mut b.children, &mut deferred);
    let asked = deferred.len();
    assert!(asked <= READ_AHEAD, "{asked}");
    assert_eq!(b.children["proxy_mcp"].missed_heartbeats, 1);
    // Fill what is left of its pipe, then answer everything.
    let state = &b.children["proxy_mcp"];
    while state
        .channel
        .send(&Message::Control(ControlMessage::Drain))
        .is_ok()
    {}
    for (_, _, message) in deferred {
        if let Message::TcpConnectRequest {
            request_id,
            session_id,
            host,
            port,
            target_service,
            session_token,
        } = message
        {
            handle_tcp_connect_request(
                TcpConnectPayload {
                    request_id,
                    session_id,
                    host,
                    port,
                    target_service,
                    session_token,
                },
                &b.children["proxy_mcp"].channel,
                "proxy_mcp",
                &b.children,
                &crate::config::MailerConfig::default(),
                &crate::config::LdapConfig::default(),
                &b.guards,
            );
        }
    }
    assert!(began.elapsed() < Duration::from_secs(8), "{asked} answers");
    stop.store(true, Ordering::SeqCst);
    drop(flood.join());
}

/// Every protocol, through the real broker handler: a silent target is waited
/// for beside the loop, and the socket of a live one is handed over with its
/// number.
#[test]
fn e2e_no_protocol_holds_the_loop() {
    let quiet = silent();
    let live = TcpListener::bind("127.0.0.1:0").unwrap();
    let live = live.local_addr().unwrap();
    for (target, key, protocol, asker) in [
        (Service::ProxySsh, "proxy_ssh", "ssh", "web"),
        (Service::ProxyRdp, "proxy_rdp", "rdp", "web"),
        (
            Service::ProxyIacs,
            "proxy_iacs",
            "iacs_modbus",
            "proxy_iacs",
        ),
        (Service::Mailer, "mailer", "", "mailer"),
        (Service::Auth, "auth", "", "auth"),
    ] {
        let mut b = bastion();
        let (mut state, side) = child(key, 13);
        let (ours, fds) = std::os::unix::net::UnixStream::pair().unwrap();
        state.fd_passing_socket = Some(ours.into());
        b.children.insert(key.to_string(), state);
        let began = Instant::now();
        for (request_id, port) in [(5, quiet.addr.port()), (6, live.port())] {
            let sid = format!("loop-{key}-{port}");
            let session_token = if protocol.is_empty() {
                Vec::new()
            } else {
                tests::token_for_at("127.0.0.1", port, &sid, target, protocol)
            };
            let mailer = crate::config::MailerConfig {
                enabled: true,
                smtp_host: "127.0.0.1".into(),
                smtp_port: port,
                ..Default::default()
            };
            let ldap = crate::config::LdapConfig {
                enabled: true,
                url: format!("ldaps://127.0.0.1:{port}"),
                ..Default::default()
            };
            handle_tcp_connect_request(
                TcpConnectPayload {
                    request_id,
                    session_id: sid,
                    host: "127.0.0.1".into(),
                    port,
                    target_service: target,
                    session_token,
                },
                &b.children[asker].channel,
                asker,
                &b.children,
                &mailer,
                &ldap,
                &b.guards,
            );
        }
        assert!(began.elapsed() < Duration::from_millis(900), "{key}");
        // The live one does not wait for the silent one.
        while answers(&side).is_empty() {
            assert!(began.elapsed() < Duration::from_secs(5), "{key}");
            b.guards.connects.wait(Duration::from_millis(20));
            b.guards.connects.finish(&b.children, mcp_connect_budget());
        }
        let fd = shared::ipc::next_fd_of(fds.as_raw_fd(), 6).expect("its socket, by number");
        let stream = TcpStream::from(fd);
        assert_eq!(stream.peer_addr().unwrap(), live, "{key}");
        assert_eq!(b.guards.connects.under_way(), 1, "{key}: the silent one");
    }
}

/// The bastion and the metadata service of a cloud, for each protocol an
/// asset names: refused before any connection, whatever the token.
#[test]
fn attack_an_asset_that_points_at_the_bastion_is_rejected() {
    let own = TcpListener::bind("127.0.0.1:0").unwrap();
    own.set_nonblocking(true).unwrap();
    let port = own.local_addr().unwrap().port();
    for (target, key, protocol, asker) in [
        (Service::ProxySsh, "proxy_ssh", "ssh", "web"),
        (Service::ProxyRdp, "proxy_rdp", "rdp", "web"),
        (
            Service::ProxyIacs,
            "proxy_iacs",
            "iacs_modbus",
            "proxy_iacs",
        ),
        (Service::ProxyDb, "proxy_db", "postgres", "proxy_db"),
        (Service::ProxyMcp, "proxy_mcp", "mcp", "web"),
    ] {
        let mut b = bastion();
        b.guards = tests::guards(false);
        let (mut state, side) = child(key, 13);
        let (ours, _fds) = std::os::unix::net::UnixStream::pair().unwrap();
        state.fd_passing_socket = Some(ours.into());
        b.children.insert(key.to_string(), state);
        let metadata = std::net::Ipv4Addr::new(169, 254, 169, 254);
        let mapped = metadata.to_ipv6_mapped().to_string();
        for host in ["127.0.0.1", &metadata.to_string(), &mapped] {
            let sid = format!("own-{key}-{host}-{port}");
            let token = tests::token_for_at(host, port, &sid, target, protocol);
            handle_tcp_connect_request(
                TcpConnectPayload {
                    request_id: 8,
                    session_id: sid,
                    host: host.into(),
                    port,
                    target_service: target,
                    session_token: token,
                },
                &b.children[asker].channel,
                asker,
                &b.children,
                &crate::config::MailerConfig::default(),
                &crate::config::LdapConfig::default(),
                &b.guards,
            );
            b.guards.connects.settle(&b.children);
            let reader = if asker == "web" { &b.web } else { &side };
            assert_eq!(refusal(reader), "Access denied", "{key} {host}");
        }
    }
    assert!(own.accept().is_err(), "nothing reached the bastion");
}

/// The places of one protocol are not those of another.
#[test]
fn attack_silent_ssh_targets_leave_their_places_to_the_directory() {
    let connects = Connects::default();
    let mut held = Vec::new();
    for n in 0..MAX_CONNECTS {
        held.push(connects.place("proxy_ssh", &format!("h{n}"), 22).unwrap());
    }
    assert!(connects.place("proxy_ssh", "one-more", 22).is_none());
    assert!(connects.place("auth", "dc01.contoso.com", 636).is_some());
    drop(held);
    assert!(connects.place("proxy_ssh", "one-more", 22).is_some());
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
    assert!(watchdog::left_alone("proxy_mcp", stopped, 3, 10));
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
    let left = |key: &str, state: &mut ChildState| watchdog::left_alone(key, state, 3, 3);
    assert!(!left("proxy_mcp", &mut state), "it answers");
    state.missed_heartbeats = 3;
    state.respawn_count = 2;
    assert!(
        !left("proxy_mcp", &mut state),
        "restarted, within the limit"
    );
    state.respawn_count = 3;
    assert!(process.try_wait().unwrap().is_none());
    assert!(left("proxy_mcp", &mut state));
    assert_eq!(state.pid, 0);
    assert!(!process.wait().unwrap().success(), "stopped by a signal");
}

/// The hourly limit holds for every service: web or the vault answering no
/// more is stopped too, instead of being restarted without end.
#[test]
fn limit_any_service_past_its_restarts_is_stopped_alone() {
    for key in ["web", "vault", "proxy_ssh", "audit"] {
        let mut process = tests::standing_process();
        let (mut state, _side) = child(key, process.id() as i32);
        (state.missed_heartbeats, state.respawn_count) = (3, 2);
        assert!(!watchdog::left_alone(key, &mut state, 3, 3), "{key}");
        state.respawn_count = 3;
        assert!(watchdog::left_alone(key, &mut state, 3, 3), "{key}");
        assert_eq!(state.pid, 0, "{key}");
        assert!(!process.wait().unwrap().success(), "{key}: by a signal");
    }
}

/// To the system, pid 0 is the group of the supervisor and -1 is everybody.
#[test]
fn attack_a_signal_for_a_stopped_service_reaches_nobody() {
    for pid in [0, -1, -2, i32::MIN] {
        assert!(!watchdog::signal(pid, Signal::SIGTERM), "{pid}");
        watchdog::reap("vault", pid);
    }
    let mut process = tests::standing_process();
    assert!(watchdog::signal(process.id() as i32, Signal::SIGKILL));
    process.wait().unwrap();
}

/// A stopped service is neither drained nor killed, even when asked to.
#[test]
fn a_stopped_service_is_not_drained_nor_killed() {
    let config = SupervisorConfig::load_from_dir_with_env(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config"),
        crate::config::Environment::Development,
    )
    .unwrap();
    for pid in [0, -1] {
        let (mut state, side) = child("vault", pid);
        kill_and_respawn(&mut state, &config, None, -1, None, None);
        drain_and_restart(&mut state, &config, None, -1, None, None);
        assert_eq!((state.pid, state.respawn_count), (pid, 0));
        assert!(side.try_recv().is_err(), "told nothing");
    }
}

/// Only the killed process is waited for: the exit of another service stays
/// to be read by the one that restarts it.
#[test]
fn a_linked_restart_never_takes_the_exit_of_another_service() {
    let (killed, other) = (tests::standing_process(), tests::standing_process());
    let pids = [killed.id() as i32, other.id() as i32];
    for pid in pids {
        assert!(watchdog::signal(pid, Signal::SIGKILL));
    }
    watchdog::reap("proxy_ssh", pids[0]);
    assert_eq!(
        waitpid(Pid::from_raw(pids[0]), None),
        Err(nix::errno::Errno::ECHILD),
        "reaped"
    );
    assert!(matches!(
        waitpid(Pid::from_raw(pids[1]), None),
        Ok(WaitStatus::Signaled(pid, _, _)) if pid.as_raw() == pids[1]
    ));
}

/// The supervisor's own loop with services stopped for good, in a group or
/// not, that missed every heartbeat: nothing is signalled for them (it would
/// stop this very process), and SSH goes on.
#[test]
fn limit_a_stopped_service_never_stops_the_bastion() {
    let mut children = HashMap::new();
    let mut silent = Vec::new();
    for key in ["vault", "access", "audit", "auth", "web", "proxy_iacs"] {
        let (mut stopped, side) = child(key, 0);
        stopped.missed_heartbeats = 9;
        children.insert(key.to_string(), stopped);
        silent.push(side);
    }
    let (mut ssh, side) = child("proxy_ssh", 0);
    let process = tests::standing_process();
    ssh.pid = process.id() as i32;
    children.insert("proxy_ssh".to_string(), ssh);
    let (said, read) = std::sync::mpsc::channel();
    let running = service("proxy_ssh", side, process, said);
    let (held, all) = run_the_loop(&mut children, read, |read| pings(read, "proxy_ssh") >= 5);
    assert!(held, "SSH is served: {all:?}");
    assert!(
        running.join().unwrap().wait().is_err(),
        "reaped at the stop"
    );
    assert!(children.values().all(|c| c.respawn_count == 0));
    for side in silent {
        assert!(
            side.try_recv().is_err(),
            "a stopped service is told nothing"
        );
    }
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

// ---- answers that cannot be given -----------------------------------------

/// Open one connection to a live server and hand it over.
fn connect_once(b: &Bastion, server: &TcpListener, request_id: u64) {
    let port = server.local_addr().unwrap().port();
    b.guards
        .connects
        .start_now(asked(request_id, port), Duration::from_secs(5), |_| false)
        .unwrap();
    b.guards.connects.settle(&b.children);
    assert_eq!(b.guards.connects.under_way(), 0, "its place is given back");
}

fn refusal(channel: &IpcChannel) -> String {
    match channel.try_recv().unwrap() {
        Message::TcpConnectResponse {
            success: false,
            error: Some(why),
            ..
        } => why,
        other => panic!("not a refusal: {other:?}"),
    }
}

/// A proxy that cannot be given the socket: web is told the connection
/// failed, and the proxy is never told of a socket it does not have.
#[test]
fn a_proxy_that_cannot_take_the_socket_is_a_failure_web_reads() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut b = bastion();
    b.children.get_mut("proxy_mcp").unwrap().fd_passing_socket = None;
    connect_once(&b, &server, 1);
    assert_eq!(
        refusal(&b.web),
        "FD passing not available for target service"
    );
    assert!(answers(&b.proxy).is_empty());

    let Bastion {
        children,
        web,
        proxy,
        fds,
        guards,
    } = bastion();
    drop(fds);
    let port = server.local_addr().unwrap().port();
    let connects = &guards.connects;
    let start = |id| connects.start_now(asked(id, port), Duration::from_secs(5), |_| false);
    start(2).unwrap();
    connects.settle(&children);
    let why = refusal(&web);
    assert!(
        why.starts_with("Failed to pass connection to proxy"),
        "{why}"
    );
    assert!(answers(&proxy).is_empty());
}

/// The proxy took the socket and its pipe is gone: web reads a failure, not
/// a visit nobody serves.
#[test]
fn a_proxy_whose_pipe_is_gone_is_a_failure_web_reads() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let Bastion {
        children,
        web,
        proxy,
        fds: _fds,
        guards,
    } = bastion();
    drop(proxy);
    let port = server.local_addr().unwrap().port();
    let connects = &guards.connects;
    connects
        .start_now(asked(1, port), Duration::from_secs(5), |_| false)
        .unwrap();
    connects.settle(&children);
    let why = refusal(&web);
    assert!(why.starts_with("Failed to notify proxy"), "{why}");
}

/// web left while its connection was opened, whether it succeeds or fails:
/// the loop goes on, the proxy hears only of the one that succeeded, and the
/// next connection is served.
#[test]
fn a_web_that_left_stops_no_connection() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let Bastion {
        mut children,
        web,
        proxy,
        fds: _fds,
        guards,
    } = bastion();
    drop(web);
    let connects = &guards.connects;
    let start = |id, refused| {
        connects
            .start_now(asked(id, port), Duration::from_secs(5), move |_| refused)
            .unwrap();
    };
    start(1, true);
    connects.settle(&children);
    start(2, false);
    connects.settle(&children);
    assert_eq!(answers(&proxy), [(2, true)]);
    let (state, web) = child("web", 11);
    children.insert("web".into(), state);
    start(3, false);
    connects.settle(&children);
    assert_eq!(answers(&web), [(3, true)]);
}

/// Through the real broker handler: past the limit web is told at once that
/// too many connections are being opened, and nothing is started.
#[test]
fn limit_a_connection_past_the_limit_is_told_at_once() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let b = bastion();
    let connects = &b.guards.connects;
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    for id in 0..MAX_CONNECTS_PER_SERVER as u64 {
        let gate = Arc::clone(&gate);
        connects
            .start_now(asked(id, port), Duration::from_secs(1), move |_| {
                let (open, turn) = &*gate;
                drop(
                    turn.wait_while(open.lock().unwrap(), |open| !*open)
                        .unwrap(),
                );
                true
            })
            .unwrap();
    }
    let sid = format!("past-the-limit-{port}");
    handle_tcp_connect_request(
        TcpConnectPayload {
            request_id: 77,
            session_id: sid.clone(),
            host: "127.0.0.1".into(),
            port,
            target_service: Service::ProxyMcp,
            session_token: tests::token_for_at("127.0.0.1", port, &sid, Service::ProxyMcp, "mcp"),
        },
        &b.children["web"].channel,
        "web",
        &b.children,
        &crate::config::MailerConfig::default(),
        &crate::config::LdapConfig::default(),
        &b.guards,
    );
    assert_eq!(refusal(&b.web), CONNECTS_BUSY);
    assert_eq!(connects.under_way(), MAX_CONNECTS_PER_SERVER);
    // What a log of the guards shows: how many, nothing of the visits.
    let shown = format!("{connects:?}");
    assert_eq!(shown, format!("Connects({MAX_CONNECTS_PER_SERVER})"));
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    connects.settle(&b.children);
}

/// A resolver that never answers for a name under `silent.test` until the
/// gate opens, and gives the loopback for any other. Counts the lookups.
struct Dns {
    gate: Arc<(Mutex<bool>, Condvar)>,
    asked: Arc<std::sync::atomic::AtomicUsize>,
}

fn silent_dns() -> (Connects, Dns) {
    let dns = Dns {
        gate: Arc::default(),
        asked: Arc::default(),
    };
    let (gate, asked) = (Arc::clone(&dns.gate), Arc::clone(&dns.asked));
    let connects = Connects::resolving_with(move |host, port| {
        asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if host.ends_with("silent.test") {
            let (open, turn) = &*gate;
            drop(
                turn.wait_while(open.lock().unwrap(), |open| !*open)
                    .unwrap(),
            );
        }
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
    });
    (connects, dns)
}

fn named(request_id: u64, host: &str, port: u16) -> Asked {
    Asked {
        host: host.into(),
        ..asked(request_id, port)
    }
}

/// Attack: the DNS server of a few assets never answers. Each connection
/// gives its place back once its time is over, the connections to one name
/// share one lookup, and another server is reached meanwhile.
#[test]
fn attack_a_silent_dns_server_does_not_hold_the_places_of_the_others() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let b = bastion();
    let (connects, dns) = silent_dns();
    let began = Instant::now();
    let short = Duration::from_millis(400);
    for id in 0..MAX_CONNECTS as u64 {
        let host = format!("mcp{}.silent.test", id % 4);
        connects
            .start_now(named(id, &host, port), short, |_| false)
            .unwrap();
    }
    assert!(
        connects
            .start_now(named(90, "up.test", port), short, |_| false)
            .is_err()
    );
    connects.settle(&b.children);
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "within their time"
    );
    let told = answers(&b.web);
    assert_eq!(told.len(), MAX_CONNECTS);
    assert!(told.iter().all(|(_, reached)| !reached));
    assert_eq!((connects.under_way(), connects.lookups()), (0, 4));
    assert_eq!(dns.asked.load(std::sync::atomic::Ordering::SeqCst), 4);
    // The names still wait, and a server that has one is reached.
    connects
        .start_now(named(91, "UP.test", port), Duration::from_secs(5), |_| {
            false
        })
        .unwrap();
    connects.settle(&b.children);
    assert_eq!(answers(&b.web), [(91, true)]);
    // The DNS answers at last: nothing is left behind.
    *dns.gate.0.lock().unwrap() = true;
    dns.gate.1.notify_all();
    let until = Instant::now() + Duration::from_secs(5);
    while connects.lookups() > 0 {
        assert!(Instant::now() < until, "a lookup is never forgotten");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The name takes its part of the connection's time, and the refusal says
/// that the DNS did not answer.
#[test]
fn limit_a_name_is_waited_for_within_the_time_of_the_connection() {
    let b = bastion();
    let (connects, dns) = silent_dns();
    let began = Instant::now();
    connects
        .start_now(
            named(1, "a.silent.test", 443),
            Duration::from_secs(1),
            |_| false,
        )
        .unwrap();
    connects.settle(&b.children);
    assert!(began.elapsed() < Duration::from_secs(3));
    assert_eq!(
        refusal(&b.web),
        "DNS resolution failed for a.silent.test: no answer within 1 s"
    );
    // The next connection to that name joins the lookup under way, whatever
    // its port, and is made when the answer comes.
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    connects
        .start_now(
            named(2, "A.silent.test", port),
            Duration::from_secs(10),
            |_| false,
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    *dns.gate.0.lock().unwrap() = true;
    dns.gate.1.notify_all();
    connects.settle(&b.children);
    assert_eq!(answers(&b.web), [(2, true)]);
    assert_eq!(dns.asked.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// Thirty-two silent names at most hold a thread; one more is told that too
/// many connections are being opened. An address needs no lookup.
#[test]
fn limit_silent_names_hold_a_bounded_number_of_threads() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let b = bastion();
    let (connects, dns) = silent_dns();
    let short = Duration::from_millis(100);
    for id in 0..MAX_LOOKUPS as u64 {
        let host = format!("n{id}.silent.test");
        connects
            .start_now(named(id, &host, port), short, |_| false)
            .unwrap();
    }
    connects.settle(&b.children);
    assert_eq!(answers(&b.web).len(), MAX_LOOKUPS);
    assert_eq!(connects.lookups(), MAX_LOOKUPS);
    connects
        .start_now(named(80, "one-more.test", port), short, |_| false)
        .unwrap();
    connects.settle(&b.children);
    assert_eq!(refusal(&b.web), CONNECTS_BUSY);
    connects
        .start_now(asked(81, port), Duration::from_secs(5), |_| false)
        .unwrap();
    connects.settle(&b.children);
    assert_eq!(answers(&b.web), [(81, true)]);
    *dns.gate.0.lock().unwrap() = true;
    dns.gate.1.notify_all();
}

/// The addresses a lookup found for somebody else are judged for this
/// connection too: a name that leads to a refused address stays refused.
#[test]
fn attack_a_shared_lookup_does_not_skip_the_refused_addresses() {
    let b = bastion();
    let (connects, _dns) = silent_dns();
    for id in 0..8 {
        connects
            .start_now(
                named(id, "metadata.test", 80),
                Duration::from_secs(5),
                |_| true,
            )
            .unwrap();
    }
    connects.settle(&b.children);
    let told = answers(&b.web);
    assert_eq!(told.len(), 8);
    assert!(told.iter().all(|(_, reached)| !reached));
}

/// A name with countless addresses: eight are tried, however many it has.
#[test]
fn limit_a_name_with_many_addresses_is_tried_eight_times() {
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let refused = connect_within(&[closed; 20], Duration::from_secs(2), |_| {
        AddrDecision::Accept
    })
    .unwrap_err();
    let said = refused.broker_message();
    assert!(said.contains("tried 8/20"), "{said}");
}

// ---- the heartbeat ---------------------------------------------------------

/// Bytes that are no message are one missed heartbeat, read once: the loop
/// does not wait for more.
#[test]
fn attack_bytes_that_are_no_message_are_a_missed_heartbeat() {
    let (mut state, proxy) = child("proxy_mcp", 12);
    // A length of zero, and the mark of the pipe.
    let sent = unsafe { libc::write(proxy.write_fd(), [0u8; 12].as_ptr().cast(), 12) };
    assert_eq!(sent, 12);
    let began = Instant::now();
    send_heartbeat("proxy_mcp", &mut state, &mut Vec::new());
    assert!(began.elapsed() < PONG_WITHIN / 2);
    assert_eq!(state.missed_heartbeats, 1);
}

/// A Pong one or two Pings late is an answer; three late is a miss.
#[test]
fn limit_a_pong_two_pings_late_is_an_answer() {
    for (seq, missed) in [(8, 0), (7, 3)] {
        let (mut state, proxy) = child("proxy_mcp", 12);
        (state.heartbeat_seq, state.missed_heartbeats) = (9, 2);
        let stats = ServiceStats::default();
        proxy
            .send(&Message::Control(ControlMessage::Pong { seq, stats }))
            .unwrap();
        send_heartbeat("proxy_mcp", &mut state, &mut Vec::new());
        assert_eq!(state.missed_heartbeats, missed, "answered {seq} to 10");
    }
}

// ---- the whole loop ---------------------------------------------------------

/// A service that runs: it answers each Ping, says what it reads, and leaves
/// when it is told to stop.
fn service(
    key: &'static str,
    side: IpcChannel,
    mut process: std::process::Child,
    said: std::sync::mpsc::Sender<(&'static str, Message)>,
) -> std::thread::JoinHandle<std::process::Child> {
    std::thread::spawn(move || {
        while let Ok(msg) = side.recv() {
            match &msg {
                Message::Control(ControlMessage::Ping { seq }) => {
                    let (seq, stats) = (*seq, ServiceStats::default());
                    let pong = Message::Control(ControlMessage::Pong { seq, stats });
                    side.send(&pong).unwrap();
                }
                Message::Control(ControlMessage::Shutdown) => {
                    drop(process.stdin.take());
                    let _ = said.send((key, msg));
                    break;
                }
                _ => {}
            }
            let _ = said.send((key, msg));
        }
        process
    })
}

/// Run the supervisor's own loop on `children` until `done` holds for what
/// the services read, then stop it as a signal does. `false`: `done` never
/// held.
fn run_the_loop(
    children: &mut HashMap<String, ChildState>,
    read: std::sync::mpsc::Receiver<(&'static str, Message)>,
    done: impl Fn(&[(&'static str, Message)]) -> bool + Send + 'static,
) -> (bool, Vec<(&'static str, Message)>) {
    let mut config = SupervisorConfig::load_from_dir_with_env(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config"),
        crate::config::Environment::Development,
    )
    .unwrap();
    config.mcp.allow_loopback_targets = true;
    let watch = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(20);
        let mut all = Vec::new();
        while !done(&all) && Instant::now() < until {
            all.extend(read.recv_timeout(Duration::from_millis(50)));
        }
        let held = done(&all);
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
        (held, all)
    });
    let every = Duration::from_millis(20);
    let mut pipes = PipeStore::new(&topology_pairs()).unwrap();
    let end = watchdog_loop(children, &config, &mut pipes, every, 3, 3, -1, None, None);
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    end.unwrap();
    watch.join().unwrap()
}

fn pings(read: &[(&str, Message)], key: &str) -> usize {
    read.iter()
        .filter(|(k, m)| *k == key && matches!(m, Message::Control(ControlMessage::Ping { .. })))
        .count()
}

/// The supervisor's loop itself: web asks for a connection to an MCP server
/// and both sides are told, while every service is pinged; a stop then ends
/// them all.
#[test]
fn e2e_the_loop_hands_over_an_mcp_connection_and_pings_everyone() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let Bastion {
        mut children,
        web,
        proxy,
        fds,
        ..
    } = bastion();
    let sid = format!("whole-loop-{port}");
    web.send(&Message::TcpConnectRequest {
        request_id: 31,
        session_id: sid.clone(),
        host: "127.0.0.1".into(),
        port,
        target_service: Service::ProxyMcp,
        session_token: tests::token_for_at("127.0.0.1", port, &sid, Service::ProxyMcp, "mcp"),
    })
    .unwrap();
    let (said, read) = std::sync::mpsc::channel();
    let mut services = Vec::new();
    for (key, side) in [("web", web), ("proxy_mcp", proxy)] {
        let process = tests::standing_process();
        children.get_mut(key).unwrap().pid = process.id() as i32;
        services.push(service(key, side, process, said.clone()));
    }
    let told = |read: &[(&str, Message)], key: &str| {
        read.iter()
            .filter(|(k, m)| {
                let opened = matches!(
                    m,
                    Message::TcpConnectResponse {
                        request_id: 31,
                        success: true,
                        ..
                    }
                );
                *k == key && opened
            })
            .count()
    };
    let (held, all) = run_the_loop(&mut children, read, move |read| {
        ["web", "proxy_mcp"]
            .iter()
            .all(|key| told(read, key) == 1 && pings(read, key) >= 3)
    });
    assert!(held, "{all:?}");
    shared::ipc::recv_fd(fds.as_raw_fd()).expect("the socket itself");
    assert!(children.values().all(|c| c.pid == -1), "all stopped");
    for service in services {
        assert!(service.join().unwrap().wait().is_err(), "and reaped");
    }
}

/// The supervisor's loop with an MCP proxy that is stopped for good: SSH is
/// pinged and keeps its process, nobody is restarted for it.
#[test]
fn e2e_a_stopped_mcp_proxy_leaves_the_loop_to_the_others() {
    let (mut stopped, proxy) = child("proxy_mcp", 0);
    stopped.missed_heartbeats = 9;
    let (mut ssh, side) = child("proxy_ssh", 0);
    let process = tests::standing_process();
    let pid = process.id();
    ssh.pid = pid as i32;
    let mut children = HashMap::from([
        ("proxy_mcp".to_string(), stopped),
        ("proxy_ssh".to_string(), ssh),
    ]);
    let (said, read) = std::sync::mpsc::channel();
    let running = service("proxy_ssh", side, process, said);
    let (held, all) = run_the_loop(&mut children, read, |read| pings(read, "proxy_ssh") >= 5);
    assert!(held, "SSH is served: {all:?}");
    let mut ssh = running.join().unwrap();
    assert_eq!(ssh.id(), pid);
    assert!(ssh.wait().is_err(), "reaped when the loop stopped");
    let restarts: Vec<_> = children.values().map(|c| c.respawn_count).collect();
    assert_eq!(restarts, [0, 0]);
    assert!(
        proxy.try_recv().is_err(),
        "the stopped proxy is told nothing"
    );
}

/// Ask for a connection to `port` as vauban-web does, with a true token.
fn ask_as_web(b: &Bastion, request_id: u64, port: u16) {
    let sid = format!("asked-{port}-{request_id}");
    handle_tcp_connect_request(
        TcpConnectPayload {
            request_id,
            session_id: sid.clone(),
            host: "127.0.0.1".into(),
            port,
            target_service: Service::ProxyMcp,
            session_token: tests::token_for_at("127.0.0.1", port, &sid, Service::ProxyMcp, "mcp"),
        },
        &b.children["web"].channel,
        "web",
        &b.children,
        &crate::config::MailerConfig::default(),
        &crate::config::LdapConfig::default(),
        &b.guards,
    );
}

/// Attack: opens go on while the watchdog left the MCP proxy stopped. Its
/// socket is still there, and connections nobody takes would fill it and
/// stop the loop of every service: each open is refused, no server reached.
#[test]
fn attack_opens_on_a_stopped_mcp_proxy_never_reach_its_socket() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let port = server.local_addr().unwrap().port();
    let mut b = bastion();
    b.children.get_mut("proxy_mcp").unwrap().pid = 0;
    for id in 0..200 {
        ask_as_web(&b, id, port);
        assert_eq!(refusal(&b.web), crate::connects::PROXY_STOPPED);
    }
    assert_eq!(b.guards.connects.under_way(), 0);
    assert!(server.accept().is_err(), "the server saw nothing");
    // Asked before it stopped, ready after: dropped, not handed over.
    let late = Asked {
        target_pid: 0,
        ..asked(900, port)
    };
    b.guards
        .connects
        .start_now(late, Duration::from_secs(5), |_| false)
        .unwrap();
    b.guards.connects.settle(&b.children);
    assert!(answers(&b.web).is_empty() && answers(&b.proxy).is_empty());
    b.fds.set_nonblocking(true).unwrap();
    let mut byte = [0u8; 1];
    assert!(std::io::Read::read(&mut b.fds, &mut byte).is_err());
}

/// A proxy that hangs without dying takes no descriptor any more: past what
/// its socket holds web reads a failure, and the loop goes on.
#[test]
fn battle_a_proxy_that_hangs_never_holds_the_loop() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let (done, ended) = std::sync::mpsc::channel();
    // On its own thread: a loop that waits is a failure, not a test stuck.
    std::thread::spawn(move || {
        let b = bastion();
        let mut refused = 0;
        // The proxy reads its pipe no more than its socket.
        for id in 0..400 {
            connect_once(&b, &server, id);
            while server.accept().is_ok() {}
            refused += answers(&b.web).iter().filter(|(_, ok)| !ok).count();
            if refused == 3 {
                break;
            }
        }
        done.send(refused).unwrap();
    });
    assert_eq!(ended.recv_timeout(Duration::from_secs(60)), Ok(3));
}
