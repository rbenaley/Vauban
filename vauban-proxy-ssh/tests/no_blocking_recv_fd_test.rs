//! The proxy takes the descriptors of the supervisor without ever waiting on
//! their socket, and by the number of the request they answer.
//!
//! The socket blocks (`socketpair_for_fd_passing`): a bare `recv_fd` with
//! nothing there holds the worker of the main loop, which then misses its
//! heartbeats and is restarted with every session. And a descriptor has no
//! name: taken without its number, the one of a session could serve another.

#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

/// The code of `source`, without its comments.
fn code(source: &str) -> String {
    source
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn descriptors_are_taken_by_number_and_without_waiting() {
    let main = code(include_str!("../src/main.rs"));
    let mut taken = 0;
    for (at, _) in main.match_indices("await_fd_of(") {
        let call: String = main[at..].chars().take_while(|c| *c != ')').collect();
        assert!(call.contains("request_id"), "{call}");
        taken += 1;
    }
    assert!(taken >= 1, "the proxy receives descriptors");
    for blocking in ["recv_fd(", "recvmsg(", "only_fd_of("] {
        assert!(
            !main.contains(blocking),
            "{blocking} may hold the main loop"
        );
    }
}

/// What the proxy calls asks before it reads, and pauses without holding its
/// thread.
#[test]
fn the_shared_receipt_never_blocks() {
    let shared = code(include_str!("../../shared/src/correlated_ipc.rs"));
    let start = shared
        .find("pub async fn await_fd_of(")
        .expect("the receipt");
    let body = &shared[start..][..shared[start..].find("\n}\n").expect("its end")];
    assert!(body.contains("next_fd_of(socket_fd, request_id)"));
    assert!(body.contains("tokio::time::sleep("));
    let ipc = code(include_str!("../../shared/src/ipc.rs"));
    let start = ipc.find("pub fn next_fd_of(").expect("next_fd_of");
    let body = &ipc[start..][..ipc[start..].find("\n}\n").expect("its end")];
    let asked = body
        .find("poll_readable(&[socket_fd], 0)")
        .expect("asks first");
    assert!(asked < body.find("take_fd(").expect("then takes"));
}
