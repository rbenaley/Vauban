//! The supervisor control loop as the supervisor drives it: brokered
//! upstream FDs, recording FD leases, control verbs and a broken pipe.
//! FDs travel over a real SCM_RIGHTS socket pair, like in production.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::test_support::wait_for;
use shared::ipc::{IpcChannel, IpcError, send_fd, socketpair_for_fd_passing};
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};

/// A running control loop and the supervisor's ends of its pipes.
struct Control {
    sup: IpcChannel,
    fd_socket: Option<OwnedFd>,
    _leaf_socket: Option<OwnedFd>,
    pending: PendingConnections,
    lease_tx: mpsc::Sender<RecordingLeaseReq>,
    tcp_tx: mpsc::UnboundedSender<Message>,
    shutdown_rx: broadcast::Receiver<()>,
    task: tokio::task::JoinHandle<ExitCode>,
}

impl Control {
    fn start(fd_passing: bool) -> Self {
        let (leaf, sup) = IpcChannel::pair().unwrap();
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let (lease_tx, lease_rx) = mpsc::channel(4);
        let (tcp_tx, tcp_rx) = mpsc::unbounded_channel();
        let pending: PendingConnections = Arc::default();
        let (fd_socket, leaf_socket, state) = if fd_passing {
            let (ours, theirs) = socketpair_for_fd_passing().unwrap();
            let state = Arc::new(FdPassingState {
                socket_fd: theirs.as_raw_fd(),
                pending: Arc::clone(&pending),
            });
            (Some(ours), Some(theirs), Some(state))
        } else {
            (None, None, None)
        };
        let task = tokio::spawn(supervisor_control_loop(
            leaf,
            shutdown_tx,
            state,
            lease_rx,
            tcp_rx,
            async {},
        ));
        Self {
            sup,
            fd_socket,
            _leaf_socket: leaf_socket,
            pending,
            lease_tx,
            tcp_tx,
            shutdown_rx,
            task,
        }
    }

    /// Hand `fd` to the leaf over SCM_RIGHTS, as the supervisor does.
    fn pass(&self, fd: &impl AsRawFd, request_id: u64) {
        send_fd(
            self.fd_socket.as_ref().unwrap().as_raw_fd(),
            fd.as_raw_fd(),
            request_id,
        )
        .unwrap();
    }

    /// Next message from the leaf, waiting for it.
    async fn next(&self) -> Message {
        wait_for("a message from the control loop", || {
            match self.sup.try_recv() {
                Ok(msg) => Some(msg),
                Err(IpcError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => None,
                Err(e) => panic!("supervisor pipe: {e}"),
            }
        })
        .await
    }

    /// Ping and wait for its Pong: every message sent before is handled.
    async fn settle(&self, seq: u64) {
        self.sup
            .send(&Message::Control(ControlMessage::Ping { seq }))
            .unwrap();
        loop {
            if let Message::Control(ControlMessage::Pong { seq: s, .. }) = self.next().await
                && s == seq
            {
                return;
            }
        }
    }

    async fn lease(
        &self,
        session_id: &str,
    ) -> tokio::sync::oneshot::Receiver<Result<File, String>> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.lease_tx
            .send(RecordingLeaseReq {
                session_id: session_id.into(),
                relative_path: format!("2026/12/{session_id}/session.mcp.jsonl"),
                read_only: false,
                reply,
            })
            .await
            .unwrap();
        rx
    }

    async fn shutdown(mut self) {
        self.sup
            .send(&Message::Control(ControlMessage::Shutdown))
            .unwrap();
        let code = tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("the loop stops on Shutdown")
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        self.shutdown_rx.recv().await.expect("shutdown broadcast");
    }
}

use std::fs::File;

/// The upstream TCP connection the supervisor brokered for a visit waits
/// in the pending map until the visit's open claims it; the request the
/// rebroker queued reaches the supervisor.
#[tokio::test]
async fn a_brokered_upstream_fd_waits_for_its_visit() {
    let control = Control::start(true);
    control.tcp_tx.send(Message::McpProxyReady).unwrap();
    assert!(matches!(control.next().await, Message::McpProxyReady));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let brokered = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut upstream, _) = listener.accept().unwrap();
    control.pass(&brokered, 1);
    control
        .sup
        .send(&Message::TcpConnectResponse {
            request_id: 1,
            session_id: "visit-b".into(),
            success: true,
            error: None,
        })
        .unwrap();
    let fd = claim_pending_wait(&control.pending, "visit-b", Duration::from_secs(5))
        .await
        .expect("the brokered FD is stashed for its visit");
    drop(brokered);
    let mut claimed = std::net::TcpStream::from(fd);
    claimed.write_all(b"hello upstream").unwrap();
    let mut got = [0u8; 14];
    upstream.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello upstream");
    control.shutdown().await;
}

/// Attack: the descriptor announced for a visit does not come (the process
/// had none left to receive it with), and its byte is read alone. Nothing
/// names a descriptor: read on, the next visit would get its neighbour's
/// connection, or its recording. The loop ends for a respawn.
#[tokio::test]
async fn attack_a_descriptor_that_does_not_come_is_never_replaced_by_the_next() {
    for lease in [false, true] {
        let control = Control::start(true);
        let (mut announced, mut reply) = (1, None);
        if lease {
            reply = Some(control.lease("visit-1").await);
            let Message::RecordingFileRequest { request_id, .. } = control.next().await else {
                panic!("expected RecordingFileRequest");
            };
            announced = request_id;
        }
        let socket = control.fd_socket.as_ref().unwrap().as_raw_fd();
        // SAFETY: one byte from a live buffer, to a socket this test owns.
        let sent = unsafe { libc::send(socket, b"F".as_ptr().cast(), 1, 0) };
        assert_eq!(sent, 1);
        control.pass(&tempfile::tempfile().unwrap(), announced);
        let (request_id, session_id, error) = (announced, "visit-1".to_string(), None);
        let first = if lease {
            Message::RecordingFileResponse {
                request_id,
                session_id,
                success: true,
                error,
            }
        } else {
            Message::TcpConnectResponse {
                request_id,
                session_id,
                success: true,
                error,
            }
        };
        let second = Message::TcpConnectResponse {
            request_id: 2,
            session_id: "visit-2".into(),
            success: true,
            error: None,
        };
        control.sup.send(&first).unwrap();
        control.sup.send(&second).unwrap();
        let code = tokio::time::timeout(Duration::from_secs(5), control.task)
            .await
            .expect("the loop ends")
            .unwrap();
        assert_eq!(code, ExitCode::from(EXIT_CODE_RESPAWN as u8));
        assert!(control.pending.lock().await.is_empty(), "lease: {lease}");
        if let Some(reply) = reply {
            assert!(reply.await.unwrap().is_err());
        }
    }
}

/// A refused connect, or a success without an FD-passing socket, stashes
/// nothing: the visit's open then fails for want of an upstream.
#[tokio::test]
async fn broker_replies_without_a_usable_fd_stash_nothing() {
    let control = Control::start(true);
    control
        .sup
        .send(&Message::TcpConnectResponse {
            request_id: 2,
            session_id: "visit-refused".into(),
            success: false,
            error: Some("connection refused".into()),
        })
        .unwrap();
    control.settle(1).await;
    assert!(control.pending.lock().await.is_empty());
    control.shutdown().await;

    let control = Control::start(false);
    control
        .sup
        .send(&Message::TcpConnectResponse {
            request_id: 3,
            session_id: "visit-unwired".into(),
            success: true,
            error: None,
        })
        .unwrap();
    control.settle(2).await;
    assert!(control.pending.lock().await.is_empty());
    control.shutdown().await;
}

/// A recording lease asks the supervisor for the file and hands the
/// recorder the FD the supervisor passes back.
#[tokio::test]
async fn a_recording_lease_gets_the_file_the_supervisor_opened() {
    let control = Control::start(true);
    let reply = control.lease("visit-r").await;
    let Message::RecordingFileRequest {
        request_id,
        session_id,
        relative_path,
        read_only,
    } = control.next().await
    else {
        panic!("expected RecordingFileRequest");
    };
    assert_eq!(session_id, "visit-r");
    assert_eq!(relative_path, "2026/12/visit-r/session.mcp.jsonl");
    assert!(!read_only);
    let mut opened = tempfile::tempfile().unwrap();
    control.pass(&opened, request_id);
    control
        .sup
        .send(&Message::RecordingFileResponse {
            request_id,
            session_id,
            success: true,
            error: None,
        })
        .unwrap();
    let mut file = reply.await.unwrap().expect("the leased file");
    file.write_all(b"{\"seq\":1}\n").unwrap();
    let mut written = String::new();
    opened.rewind().unwrap();
    opened.read_to_string(&mut written).unwrap();
    assert_eq!(written, "{\"seq\":1}\n");
    control.shutdown().await;
}

/// A late reply (its requester gone) still consumes its FD: the next
/// lease gets its own file, never the stale one.
#[tokio::test]
async fn a_late_recording_reply_never_shifts_onto_the_next_lease() {
    let control = Control::start(true);
    let mut stale = tempfile::tempfile().unwrap();
    control.pass(&stale, 999);
    control
        .sup
        .send(&Message::RecordingFileResponse {
            request_id: 999,
            session_id: "visit-gone".into(),
            success: true,
            error: None,
        })
        .unwrap();
    control.settle(1).await;

    let reply = control.lease("visit-next").await;
    let Message::RecordingFileRequest { request_id, .. } = control.next().await else {
        panic!("expected RecordingFileRequest");
    };
    let mut fresh = tempfile::tempfile().unwrap();
    control.pass(&fresh, request_id);
    control
        .sup
        .send(&Message::RecordingFileResponse {
            request_id,
            session_id: "visit-next".into(),
            success: true,
            error: None,
        })
        .unwrap();
    let mut file = reply.await.unwrap().unwrap();
    file.write_all(b"next").unwrap();
    let (mut s, mut f) = (String::new(), String::new());
    stale.rewind().unwrap();
    stale.read_to_string(&mut s).unwrap();
    fresh.rewind().unwrap();
    fresh.read_to_string(&mut f).unwrap();
    assert_eq!(s, "", "the stale FD was closed, not handed out");
    assert_eq!(f, "next");
    control.shutdown().await;
}

/// The supervisor's refusal reaches the recorder with its reason, or a
/// generic one when it gave none.
#[tokio::test]
async fn a_refused_recording_lease_tells_the_recorder_why() {
    let control = Control::start(true);
    for (error, expect) in [
        (Some("disk full".to_string()), "disk full"),
        (None, "recording open failed"),
    ] {
        let reply = control.lease("visit-x").await;
        let Message::RecordingFileRequest { request_id, .. } = control.next().await else {
            panic!("expected RecordingFileRequest");
        };
        control
            .sup
            .send(&Message::RecordingFileResponse {
                request_id,
                session_id: "visit-x".into(),
                success: false,
                error,
            })
            .unwrap();
        assert_eq!(reply.await.unwrap().unwrap_err(), expect);
    }
    control.shutdown().await;
}

/// Without an FD-passing socket no lease is asked for, and a stray
/// success reply is dropped.
#[tokio::test]
async fn without_fd_passing_a_lease_fails_at_once() {
    let control = Control::start(false);
    let reply = control.lease("visit-u").await;
    assert_eq!(
        reply.await.unwrap().unwrap_err(),
        "FD passing not configured"
    );
    control
        .sup
        .send(&Message::RecordingFileResponse {
            request_id: 1,
            session_id: "visit-u".into(),
            success: true,
            error: None,
        })
        .unwrap();
    control.settle(1).await;
    control.shutdown().await;
}

/// The supervisor gone: a lease asked for then fails with the cause, the
/// queued rebroker request is dropped, and the loop stops and broadcasts
/// the shutdown.
#[tokio::test]
async fn a_lease_asked_after_the_supervisor_left_fails_and_the_loop_stops() {
    let (leaf, sup) = IpcChannel::pair().unwrap();
    let (fd_ours, fd_theirs) = socketpair_for_fd_passing().unwrap();
    let (shutdown_tx, mut shutdown_rx) = broadcast::channel(1);
    let (lease_tx, lease_rx) = mpsc::channel(1);
    let (tcp_tx, tcp_rx) = mpsc::unbounded_channel();
    let (reply, rx) = tokio::sync::oneshot::channel();
    lease_tx
        .send(RecordingLeaseReq {
            session_id: "visit-l".into(),
            relative_path: "2026/12/visit-l/session.mcp.jsonl".into(),
            read_only: false,
            reply,
        })
        .await
        .unwrap();
    tcp_tx.send(Message::McpProxyReady).unwrap();
    drop(sup);
    let state = Arc::new(FdPassingState {
        socket_fd: fd_theirs.as_raw_fd(),
        pending: Arc::default(),
    });
    let code = tokio::time::timeout(
        Duration::from_secs(5),
        supervisor_control_loop(leaf, shutdown_tx, Some(state), lease_rx, tcp_rx, async {}),
    )
    .await
    .expect("the loop stops when the supervisor is gone");
    assert_eq!(code, ExitCode::SUCCESS);
    let err = rx.await.unwrap().unwrap_err();
    assert!(err.starts_with("RecordingFileRequest send failed"), "{err}");
    shutdown_rx.recv().await.unwrap();
    drop(fd_ours);
}

/// Drain is answered with DrainComplete; stray Pongs, DrainCompletes and
/// unrelated messages are ignored; a fresh identity is installed. A frame
/// the loop cannot read ends it (the supervisor restarts the leaf).
#[tokio::test]
async fn control_verbs_and_a_broken_frame() {
    let control = Control::start(false);
    control
        .sup
        .send(&Message::Control(ControlMessage::Drain))
        .unwrap();
    assert!(matches!(
        control.next().await,
        Message::Control(ControlMessage::DrainComplete {
            pending_requests: 0
        })
    ));
    let (cert_der, key_pem) = identity();
    for msg in [
        Message::Control(ControlMessage::Pong {
            seq: 1,
            stats: ServiceStats::default(),
        }),
        Message::Control(ControlMessage::DrainComplete {
            pending_requests: 3,
        }),
        Message::McpProxyReady,
        Message::McpTunnelIdentityProvision {
            cert_der,
            key_pem: shared::messages::SensitiveString::new(key_pem),
        },
    ] {
        control.sup.send(&msg).unwrap();
    }
    control.settle(7).await;
    assert!(crate::tunnel::identity().is_some());

    // A header announcing a frame larger than any message.
    let header = u32::MAX.to_le_bytes();
    // SAFETY: writes 4 bytes from a live buffer to our own pipe end.
    let n = unsafe { libc::write(control.sup.write_fd(), header.as_ptr().cast(), header.len()) };
    assert_eq!(n, 4);
    let Control {
        task,
        mut shutdown_rx,
        ..
    } = control;
    let code = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("an unreadable frame ends the loop")
        .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    shutdown_rx.recv().await.unwrap();
}

fn identity() -> (Vec<u8>, String) {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["vauban-proxy-mcp.internal".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (cert.der().to_vec(), key.serialize_pem())
}
