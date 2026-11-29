//! Runtime tests of the SFTP listener hand-off, without a full
//! fork+exec: the key survives a restart, the descriptor can be read
//! again after a rewind, and a socket made non-blocking before the
//! hand-off is still non-blocking and accepting on the other side.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use shared::sshd_host_key::{
    host_key_fingerprint, load_or_generate_host_key, prepare_host_key_fd, read_host_key_from_fd,
    rewind_host_key_fd,
};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

fn key_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("sftp_host_ed25519")
}

#[test]
fn first_boot_creates_a_private_key_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = key_path(&dir);
    drop(prepare_host_key_fd(&path).expect("first boot generates"));
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn restart_reads_the_same_key() {
    // A client that pinned the host key must not see it change when the
    // bastion restarts.
    let dir = tempfile::tempdir().unwrap();
    let path = key_path(&dir);
    let first = read_host_key_from_fd(prepare_host_key_fd(&path).unwrap()).unwrap();
    let second = read_host_key_from_fd(prepare_host_key_fd(&path).unwrap()).unwrap();
    assert_eq!(host_key_fingerprint(&first), host_key_fingerprint(&second));
    // And the fingerprint the supervisor computes is the same one.
    let again = load_or_generate_host_key(&path).unwrap();
    assert_eq!(host_key_fingerprint(&first), host_key_fingerprint(&again));
    assert!(host_key_fingerprint(&first).starts_with("SHA256:"));
}

#[test]
fn respawned_proxy_reads_the_key_again_after_a_rewind() {
    let dir = tempfile::tempdir().unwrap();
    let path = key_path(&dir);
    let raw = prepare_host_key_fd(&path).unwrap().into_raw_fd();

    // First proxy: reads a duplicate to the end. The position is on the
    // shared file table entry, so the supervisor's descriptor is at EOF.
    let dup = |fd| unsafe { OwnedFd::from_raw_fd(libc::dup(fd)) };
    let first = read_host_key_from_fd(dup(raw)).expect("first read");
    assert!(
        read_host_key_from_fd(dup(raw)).is_err(),
        "without a rewind the next proxy reads nothing"
    );

    rewind_host_key_fd(raw).expect("rewind");
    let second = read_host_key_from_fd(dup(raw)).expect("read after rewind");
    assert_eq!(host_key_fingerprint(&first), host_key_fingerprint(&second));
    unsafe { libc::close(raw) };
}

#[test]
fn listener_made_non_blocking_before_the_hand_off_stays_so() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let raw = listener.as_raw_fd();
    // What the child holds: the same file table entry, another number.
    let inherited = unsafe { libc::dup(raw) };
    std::mem::forget(listener);

    let flags = unsafe { libc::fcntl(inherited, libc::F_GETFL) };
    assert!(flags >= 0);
    assert_ne!(flags & libc::O_NONBLOCK, 0, "O_NONBLOCK is inherited");

    let child_side = unsafe { std::net::TcpListener::from_raw_fd(inherited) };
    // Nothing pending: a non-blocking accept returns at once.
    assert_eq!(
        child_side.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let _client = std::net::TcpStream::connect(addr).unwrap();
    let mut accepted = None;
    for _ in 0..200 {
        match child_side.accept() {
            Ok(pair) => {
                accepted = Some(pair);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => panic!("accept: {e}"),
        }
    }
    assert!(accepted.is_some(), "the inherited socket accepts");
    unsafe { libc::close(raw) };
}
