//! Pin tests for the SFTP listener hand-off.
//!
//! Same model as the IACS sshd: the supervisor binds the socket and
//! prepares the host key before it forks; `vauban-proxy-ssh` inherits
//! the two descriptors and never binds or opens a path itself.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

const SUPERVISOR_MAIN: &str = include_str!("../src/main.rs");

/// Production part of the supervisor source (tests excluded).
fn prod() -> &'static str {
    SUPERVISOR_MAIN
        .split("\n#[cfg(test)]\nmod tests {")
        .next()
        .unwrap()
}

/// Position of the first call site of `spawn_child` (not its definition).
fn first_spawn_call() -> usize {
    prod()
        .match_indices("spawn_child(")
        .find(|(pos, _)| !prod()[pos.saturating_sub(3)..*pos].ends_with("fn "))
        .map(|(pos, _)| pos)
        .expect("at least one spawn_child callsite")
}

fn function_body(name: &str) -> &'static str {
    let start = prod()
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("fn {name} must exist"));
    let rest = &prod()[start..];
    let end = rest.find("\n}\n").expect("end of function");
    &rest[..end]
}

#[test]
fn supervisor_prepares_the_sftp_listener_before_any_spawn() {
    let call = prod()
        .find("prepare_sftp_listener(&config.ssh.sftp)")
        .expect("run_supervisor must prepare the SFTP listener");
    assert!(
        call < first_spawn_call(),
        "the SFTP listener must be bound before the first child is spawned"
    );
}

#[test]
fn nothing_is_bound_when_the_listener_is_disabled() {
    let call = prod()
        .find("prepare_sftp_listener(&config.ssh.sftp)")
        .unwrap();
    let before = &prod()[call.saturating_sub(200)..call];
    assert!(
        before.contains("if config.ssh.sftp.enabled {"),
        "the preparation must sit under the `enabled` switch"
    );
    // The preparation is the only place that binds or creates the key.
    assert_eq!(prod().matches("TcpListener::bind(sftp_addr)").count(), 1);
    let body = function_body("prepare_sftp_listener");
    assert!(body.contains("TcpListener::bind(sftp_addr)"));
    assert!(body.contains("sshd_host_key::prepare_host_key_fd("));
}

#[test]
fn listener_is_non_blocking_before_the_fork() {
    // The proxy has no CAP_FCNTL after cap_enter: O_NONBLOCK is set
    // here, on the file table entry the child inherits.
    let body = function_body("prepare_sftp_listener");
    let bind = body.find("TcpListener::bind(sftp_addr)").unwrap();
    let nonblocking = body
        .find("sftp_socket.set_nonblocking(true)")
        .expect("set_nonblocking on the SFTP socket");
    assert!(bind < nonblocking);
}

#[test]
fn sftp_block_does_not_disturb_the_iacs_pins() {
    // The IACS pins look for the first occurrence of these two texts.
    // The SFTP code must not contain them, wherever it is placed.
    let body = function_body("prepare_sftp_listener");
    assert!(!body.contains("TcpListener::bind(addr)"));
    assert!(!body.contains("listener.set_nonblocking(true)"));
    let iacs_bind = prod().find("TcpListener::bind(addr)").unwrap();
    let window = &prod()[iacs_bind.saturating_sub(800)..iacs_bind];
    assert!(window.contains("industrial.iacs_tunnel.bind_addr"));
}

#[test]
fn host_key_descriptor_is_rewound_before_every_hand_off() {
    let body = function_body("push_sftp_inheritable_fds");
    let rewind = body
        .find("rewind_host_key_fd(runtime.host_key_fd)")
        .expect("rewind before the hand-off");
    let push = body.find("env::HOST_KEY_FD").unwrap();
    assert!(rewind < push);
}

#[test]
fn descriptors_are_named_by_the_shared_constants() {
    let body = function_body("push_sftp_inheritable_fds");
    assert!(body.contains("shared::sftp_mandate::env::LISTENER_FD"));
    assert!(body.contains("shared::sftp_mandate::env::HOST_KEY_FD"));
    // No literal copy of the names in the supervisor.
    assert!(!prod().contains("\"VAUBAN_SFTP_LISTENER_FD\""));
    assert!(!prod().contains("\"VAUBAN_SFTP_HOST_KEY_FD\""));
}

#[test]
fn fingerprint_goes_to_web_and_the_private_key_is_not_kept() {
    let env = function_body("service_env_with_token");
    assert!(env.contains("service_key == \"web\""));
    assert!(env.contains("env::HOST_KEY_FINGERPRINT"));
    // The runtime structure holds descriptors and a fingerprint, no key.
    let start = prod().find("struct SftpListenerRuntime {").unwrap();
    let def = &prod()[start..start + prod()[start..].find("\n}\n").unwrap()];
    assert!(!def.contains("PrivateKey"));
}
