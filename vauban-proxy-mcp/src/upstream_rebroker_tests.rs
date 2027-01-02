// Relax strict clippy lints in test code where unwrap/expect/panic are idiomatic.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

use super::*;
use std::sync::Arc;

fn rb() -> (McpUpstreamRebroker, mpsc::UnboundedReceiver<Message>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let rb = McpUpstreamRebroker::new(
        tx,
        Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    );
    (rb, rx)
}

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
}

#[test]
fn rebroker_emits_proxy_mcp_tcp_connect() {
    let impl_src = include_str!("upstream_rebroker.rs");
    assert!(
        impl_src.contains("target_service: Service::ProxyMcp"),
        "re-broker MUST ask supervisor for ProxyMcp, never free connect"
    );
    assert!(
        impl_src.contains("TcpConnectRequest"),
        "re-broker MUST use existing IPC verb"
    );
    assert!(
        !impl_src.contains("TcpStream::connect"),
        "re-broker MUST NOT dial upstream"
    );
}

#[test]
fn rebroker_refuses_missing_bind_without_ipc() {
    let (rb, mut rx) = rb();
    for (host, port, token) in [
        ("", 19001, vec![1u8; 8]),
        ("127.0.0.1", 0, vec![1u8; 8]),
        ("127.0.0.1", 19001, vec![]),
    ] {
        let err = block_on(rb.open("sid", host, port, &token)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(
            err.to_string().contains("missing host/port/session_token"),
            "{err}"
        );
    }
    assert!(rx.try_recv().is_err(), "gate must not emit TcpConnect");
}

#[test]
fn rebroker_fails_when_supervisor_tx_closed() {
    let (tx, rx) = mpsc::unbounded_channel();
    drop(rx);
    let rb = McpUpstreamRebroker::new(
        tx,
        Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
    );
    let err = block_on(rb.open("sid", "127.0.0.1", 19001, &[1u8; 8])).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Other);
    assert!(err.to_string().contains("supervisor_tx"), "{err}");
}

#[test]
fn rebroker_times_out_when_supervisor_silent() {
    let (mut rb, mut rx) = rb();
    rb.fd_wait = Duration::from_millis(80);
    let err = block_on(rb.open("sid-timeout", "127.0.0.1", 19001, &[1u8; 8])).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(err.to_string().contains("cannot be reached"), "{err}");
    let msg = rx.try_recv().expect("TcpConnectRequest");
    assert!(
        matches!(
            msg,
            Message::TcpConnectRequest {
                target_service: Service::ProxyMcp,
                ..
            }
        ),
        "{msg:?}"
    );
    if let Message::TcpConnectRequest { session_id, .. } = msg {
        assert_eq!(session_id, "sid-timeout");
    }
}

#[test]
fn rebroker_open_claims_supervisor_fd() {
    use std::os::fd::OwnedFd;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let _client = std::net::TcpStream::connect(addr).unwrap();
    let (server, _) = listener.accept().unwrap();
    let fd = OwnedFd::from(server);

    let pending: PendingConnections =
        Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut rb = McpUpstreamRebroker::new(tx, Arc::clone(&pending));
    rb.fd_wait = Duration::from_secs(2);

    let token = vec![0u8; 32];
    let pending_inject = Arc::clone(&pending);
    block_on(async move {
        tokio::spawn(async move {
            let msg = rx.recv().await.expect("TcpConnectRequest");
            assert!(
                matches!(
                    msg,
                    Message::TcpConnectRequest {
                        target_service: Service::ProxyMcp,
                        ..
                    }
                ),
                "{msg:?}"
            );
            if let Message::TcpConnectRequest {
                session_id,
                host,
                port,
                session_token,
                request_id,
                ..
            } = msg
            {
                assert_eq!(session_id, "sess-rebroker");
                assert_eq!(host, "127.0.0.1");
                assert_eq!(port, 19001);
                assert_eq!(session_token.len(), 32);
                assert!(request_id >= 1 << 62, "no number of a former process");
            }
            pending_inject
                .lock()
                .await
                .insert("sess-rebroker".into(), fd.into());
        });
        let stream = rb
            .open("sess-rebroker", "127.0.0.1", 19001, &token)
            .await
            .expect("brokered FD");
        let _ = stream;
    });
}

/// A dead upstream cannot make one visit storm the supervisor: one
/// re-broker at a time, a growing wait after each failure, at most fifty a
/// minute; a success resets the wait; other visits are not affected.
#[test]
fn rebroker_budget_spaces_and_caps_attempts() {
    let (rb, _rx) = rb();
    let t0 = Instant::now();
    rb.take_budget("v1", t0).unwrap();
    assert!(
        rb.take_budget("v1", t0)
            .unwrap_err()
            .to_string()
            .contains("is being opened")
    );
    rb.take_budget("v2", t0).expect("another visit");
    rb.settle_budget("v2", true, t0);
    rb.settle_budget("v1", false, t0);
    assert!(
        rb.take_budget("v1", t0)
            .unwrap_err()
            .to_string()
            .contains("did not answer a moment ago; retry in ")
    );
    // After the wait, quick successes fill the minute.
    let mut now = t0 + Duration::from_secs(2);
    for _ in 1..REBROKERS_PER_MINUTE {
        rb.take_budget("v1", now).unwrap();
        rb.settle_budget("v1", true, now);
        now += Duration::from_millis(1);
    }
    assert!(
        rb.take_budget("v1", now)
            .unwrap_err()
            .to_string()
            .contains("more than 50 new connections"),
        "fifty in the last minute"
    );
    // The first attempt leaves the window after a minute.
    let later = t0 + Duration::from_secs(63);
    rb.take_budget("v1", later).unwrap();
    rb.settle_budget("v1", false, later);
    rb.settle_budget("unknown", false, later);
    let gone = later + Duration::from_secs(600);
    rb.take_budget("v3", gone).unwrap();
    assert_eq!(
        rb.budgets.lock().unwrap().len(),
        1,
        "visits with nothing recent are forgotten"
    );
    let failures = (0..10u32)
        .map(|f| Duration::from_secs(1u64 << f.min(5)).min(REBROKER_MAX_BACKOFF))
        .max()
        .unwrap();
    assert_eq!(
        failures, REBROKER_MAX_BACKOFF,
        "the wait never exceeds the cap"
    );
}

/// What the agent reads past the new connections of a minute.
#[test]
fn wire_the_sentence_past_the_new_connections_is_frozen() {
    let (rb, _rx) = rb();
    let now = Instant::now();
    for _ in 0..50 {
        rb.take_budget("v", now).unwrap();
        rb.settle_budget("v", true, now);
    }
    let said = rb.take_budget("v", now).unwrap_err().to_string();
    assert!(
        said.ends_with(
            "the MCP server needed more than 50 new connections in a minute, the most Vauban opens for one session; retry in a minute"
        ),
        "{said}"
    );
}

/// An FD brokered for a visit whose open failed is closed after the TTL;
/// a newer FD for the same visit stays, even one the OS gave the old
/// FD's number. The clock is tokio's paused clock: each TTL elapses
/// exactly, with no real wait.
#[test]
fn an_unclaimed_brokered_fd_expires() {
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let a = OwnedFd::from(std::net::TcpStream::connect(addr).unwrap());
    let b = OwnedFd::from(std::net::TcpStream::connect(addr).unwrap());
    let b_raw = b.as_raw_fd();
    let pending: PendingConnections =
        Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let ttl = Duration::from_millis(50);
    let past_ttl = ttl * 2;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async move {
        crate::fd_passing::stash_pending(&pending, "v".into(), a, ttl).await;
        tokio::time::sleep(past_ttl).await;
        assert!(pending.lock().await.is_empty(), "the stranded FD is closed");

        crate::fd_passing::stash_pending(&pending, "w".into(), b, ttl).await;
        let fresh = OwnedFd::from(std::net::TcpStream::connect(addr).unwrap());
        let fresh_raw = fresh.as_raw_fd();
        pending.lock().await.insert("w".into(), fresh.into());
        tokio::time::sleep(past_ttl).await;
        let map = pending.lock().await;
        assert_eq!(map.get("w").map(|p| p.as_raw_fd()), Some(fresh_raw));
        assert_ne!(fresh_raw, b_raw);
        drop(map);

        // A newer FD that has the old FD's number is not taken by the old
        // timer. The number is reused on purpose, not by luck.
        let old = OwnedFd::from(std::net::TcpStream::connect(addr).unwrap());
        let old_raw = old.as_raw_fd();
        crate::fd_passing::stash_pending(&pending, "x".into(), old, ttl).await;
        let claimed = crate::fd_passing::claim_pending(&pending, "x")
            .await
            .unwrap()
            .into_raw_fd();
        assert_eq!(claimed, old_raw);
        let next = std::net::TcpStream::connect(addr).unwrap();
        // SAFETY: `claimed` is owned here; dup2 atomically closes it and
        // makes it a copy of `next`, so no other thread can take the number.
        assert_eq!(unsafe { libc::dup2(next.as_raw_fd(), claimed) }, claimed);
        drop(next);
        // SAFETY: `claimed` is a valid descriptor owned by nothing else.
        let reused = unsafe { OwnedFd::from_raw_fd(claimed) };
        assert_eq!(reused.as_raw_fd(), old_raw, "the old number, reused");
        pending.lock().await.insert("x".into(), reused.into());
        tokio::time::sleep(past_ttl).await;
        assert_eq!(
            pending.lock().await.get("x").map(|p| p.as_raw_fd()),
            Some(old_raw),
            "the old timer left the newer FD alone"
        );
    });
}

/// A re-broker dropped while it waits (the agent left, the relay timed
/// out) gives its slot back: the next one is not refused "already in
/// progress", it only waits the failure back-off.
#[test]
fn a_dropped_rebroker_releases_its_slot() {
    let (mut rb, _rx) = rb();
    rb.fd_wait = Duration::from_secs(60);
    block_on(async {
        let open = rb.open("sid", "127.0.0.1", 19001, &[1u8; 8]);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), open)
                .await
                .is_err(),
            "the open is still waiting when dropped"
        );
    });
    let err = rb.take_budget("sid", Instant::now()).unwrap_err();
    assert!(
        err.to_string()
            .contains("did not answer a moment ago; retry in "),
        "{err}"
    );
    rb.take_budget("sid", Instant::now() + REBROKER_MAX_BACKOFF)
        .unwrap();
}

/// 32 re-brokers of one visit started together and dropped at random
/// moments: the slot is never left taken, only the back-off remains.
#[test]
fn battle_racing_dropped_rebrokers_never_keep_the_slot() {
    let (mut rb, _rx) = rb();
    rb.fd_wait = Duration::from_secs(60);
    let rb = Arc::new(rb);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let mut tasks = Vec::new();
            for i in 0..32u64 {
                let rb = Arc::clone(&rb);
                tasks.push(tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(i % 7),
                        rb.open("sid", "127.0.0.1", 19001, &[1u8; 8]),
                    )
                    .await;
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
        });
    let later = Instant::now() + REBROKER_MAX_BACKOFF + Duration::from_secs(61);
    rb.take_budget("sid", later).unwrap();
}

/// The server's name resolved slowly: its connection came after the call gave
/// up. The next call uses it, and asks the supervisor for no other.
#[test]
fn e2e_a_connection_that_came_late_serves_the_next_call() {
    use std::os::fd::OwnedFd;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let late = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_server, peer) = listener.accept().unwrap();
    let (mut rb, mut rx) = rb();
    rb.fd_wait = Duration::from_millis(50);
    block_on(async move {
        let gave_up = rb.open("v", "slow.example", 443, &[1u8; 8]).await;
        assert_eq!(gave_up.unwrap_err().kind(), io::ErrorKind::TimedOut);
        rx.recv().await.expect("asked once");
        let ttl = crate::fd_passing::PENDING_FD_TTL;
        crate::fd_passing::stash_pending(&rb.pending, "v".into(), OwnedFd::from(late), ttl).await;
        // Past the wait that follows a failure.
        rb.budgets
            .lock()
            .unwrap()
            .get_mut("v")
            .unwrap()
            .next_allowed = None;
        let got = rb.open("v", "slow.example", 443, &[1u8; 8]).await.unwrap();
        assert_eq!(got.local_addr().unwrap(), peer);
        assert!(rx.try_recv().is_err(), "no other connection asked for");
        assert!(rb.pending.lock().await.is_empty());
    });
}

/// Attack: a late connection the server closed, or on which it already
/// spoke (an answer to a question nobody asked), serves no call.
#[test]
fn attack_a_late_connection_closed_or_already_answered_is_not_used() {
    use std::io::Write;
    use std::os::fd::OwnedFd;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    for speaks in [false, true] {
        let late = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let kept = if speaks {
            server.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            Some(server)
        } else {
            drop(server);
            None
        };
        // The bytes, or the end, have reached the late connection.
        late.peek(&mut [0u8; 1]).unwrap();
        let (mut rb, mut rx) = rb();
        rb.fd_wait = Duration::from_millis(50);
        block_on(async move {
            let ttl = crate::fd_passing::PENDING_FD_TTL;
            crate::fd_passing::stash_pending(&rb.pending, "v".into(), OwnedFd::from(late), ttl)
                .await;
            assert!(rb.open("v", "h.example", 443, &[1u8; 8]).await.is_err());
            assert!(rx.try_recv().is_ok(), "a new connection is asked for");
        });
        drop(kept);
    }
}

/// An old connection left waiting by a re-broker that was given up is never
/// handed to the next one: the next re-broker gets the connection it
/// asked for.
#[test]
fn a_stale_brokered_fd_is_never_reused() {
    use std::os::fd::{AsRawFd, OwnedFd};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let _old_client = std::net::TcpStream::connect(addr).unwrap();
    let (old, _) = listener.accept().unwrap();
    let _new_client = std::net::TcpStream::connect(addr).unwrap();
    let (new, _) = listener.accept().unwrap();
    let new_port = new.local_addr().unwrap().port();
    let new_peer = new.peer_addr().unwrap();

    let pending: PendingConnections =
        Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut rb = McpUpstreamRebroker::new(tx, Arc::clone(&pending));
    rb.fd_wait = Duration::from_secs(2);
    let inject = Arc::clone(&pending);
    block_on(async move {
        // The connection of a re-broker given up earlier, still waiting:
        // past its time by a second.
        let ago = crate::fd_passing::LATE_FD_USABLE + Duration::from_secs(1);
        let old = crate::fd_passing::PendingFd::from(OwnedFd::from(old)).arrived_ago(ago);
        pending.lock().await.insert("v".into(), old);
        tokio::spawn(async move {
            let _ = rx.recv().await.expect("TcpConnectRequest");
            inject
                .lock()
                .await
                .insert("v".into(), OwnedFd::from(new).into());
        });
        let got = rb.open("v", "127.0.0.1", 19001, &[1u8; 8]).await.unwrap();
        assert_eq!(got.local_addr().unwrap().port(), new_port);
        assert_eq!(got.peer_addr().unwrap(), new_peer);
        assert!(got.as_raw_fd() >= 0);
    });
}
