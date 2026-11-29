//! Pins on how the SFTP listener is wired into the proxy.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

const MAIN: &str = include_str!("../src/main.rs");
const BACKEND: &str = include_str!("../src/sftp_backend.rs");

/// Production part of `main.rs`.
fn prod() -> &'static str {
    MAIN.split("\n#[cfg(test)]\nmod tests {").next().unwrap()
}

fn position(needle: &str) -> usize {
    prod()
        .find(needle)
        .unwrap_or_else(|| panic!("`{needle}` not found in main.rs"))
}

#[test]
fn host_key_is_read_before_the_sandbox() {
    // After `cap_enter` the proxy opens nothing: the key is read from
    // its inherited descriptor first.
    let key = position("shared::sshd_host_key::read_host_key_from_fd(owned)");
    let sandbox = position("capsicum::setup_service_sandbox_with_listeners(");
    assert!(key < sandbox);
}

#[test]
fn one_sandbox_call_with_the_listener_declared() {
    assert_eq!(prod().matches("capsicum::setup_service_sandbox").count(), 1);
    let call = position("capsicum::setup_service_sandbox_with_listeners(");
    let args = &prod()[call..call + 300];
    assert!(args.contains("listener_fds.as_deref()"));
}

#[test]
fn listener_is_wrapped_after_the_sandbox_and_never_made_non_blocking_here() {
    let sandbox = position("capsicum::setup_service_sandbox_with_listeners(");
    let wrap = position("std::net::TcpListener::from_raw_fd(fd)");
    assert!(sandbox < wrap);
    // The supervisor set O_NONBLOCK before the fork: after `cap_enter`
    // the proxy has no right to change descriptor flags.
    let after = &prod()[sandbox..];
    let code: String = after
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!code.contains(".set_nonblocking("));
}

#[test]
fn environment_of_the_listener_is_cleared() {
    for name in ["LISTENER_FD", "HOST_KEY_FD", "MAX_CONNECTIONS_PER_MANDATE"] {
        let read = format!("std::env::var(shared::sftp_mandate::env::{name})");
        let cleared = format!("std::env::remove_var(shared::sftp_mandate::env::{name})");
        assert!(prod().contains(&read), "{read}");
        assert!(prod().contains(&cleared), "{cleared}");
    }
}

#[test]
fn without_a_listener_descriptor_the_proxy_serves_terminals_as_before() {
    assert!(prod().contains("(None, _) => None,"));
    assert!(prod().contains("SFTP listener not configured"));
    // And a listener without its key refuses to start.
    assert!(prod().contains("SFTP listener descriptor present without its host key descriptor"));
}

#[test]
fn the_main_loop_stays_the_only_reader_and_writer_of_the_supervisor_pipe() {
    // The listener asks through a channel; the loop writes.
    assert!(prod().contains("Some(request) = supervisor_out_rx.recv() =>"));
    assert!(prod().contains("sftp.broker.deliver(&session_id, Ok(fd))"));
    assert!(!BACKEND.contains("supervisor_channel"));
    assert!(!BACKEND.contains("IpcChannel"));
}

#[test]
fn web_messages_of_the_listener_are_taken_before_the_terminal_dispatch() {
    let taken = position("sftp.listener.handle_web_message(&msg)");
    let dispatch = position("if let Err(e) = handle_web_message(");
    assert!(taken < dispatch);
}

#[test]
fn backend_never_connects_and_never_opens_a_path() {
    for forbidden in [
        "TcpStream",
        "TcpListener",
        "File::open",
        "File::create",
        "OpenOptions",
        "DirectFallback::Allowed",
    ] {
        assert!(
            !BACKEND.contains(forbidden),
            "`{forbidden}` in sftp_backend.rs"
        );
    }
    assert!(BACKEND.contains("direct_fallback: DirectFallback::Refused"));
    assert!(BACKEND.contains("preconnected_fd: Some(socket)"));
}

#[test]
fn credential_is_decrypted_after_the_socket_arrived() {
    // `authenticate` receives the socket; the vault is asked inside it.
    let body = BACKEND
        .split("async fn authenticate(")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("authenticate body");
    let decrypt = body.find("self.credential(resolution)").expect("vault");
    let connect = body.find("connect_authenticated(").expect("connect");
    assert!(decrypt < connect);
    let broker = BACKEND
        .split("async fn broker_connect(")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("broker_connect body");
    assert!(
        !broker.contains("vault"),
        "no secret is decrypted before the socket"
    );
}

#[test]
fn recheck_asks_for_the_sftp_protocol() {
    assert!(BACKEND.contains("authorize_protocol(user_uuid, asset_uuid, PROTOCOL_SFTP)"));
}

#[test]
fn structural_checks_pass() {
    let root = env!("CARGO_MANIFEST_DIR");
    for script in [
        "check_sftp_no_direct_socket.sh",
        "check_ssh_recording_fd.sh",
    ] {
        let output = std::process::Command::new("bash")
            .arg(format!("{root}/scripts/{script}"))
            .output()
            .expect("run script");
        assert!(
            output.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
