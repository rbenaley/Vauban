//! Boot of the real `vauban-proxy-mcp` binary under a fake supervisor.
//!
//! The leaf must hold its tunnel identity before it enters the sandbox
//! and before its control loop runs. The pre-sandbox wait answers a Ping
//! with all-zero stats; the main control loop counts every Ping it
//! answers (`requests_processed >= 1`). That difference tells the two
//! loops apart from outside the process.
//!
//! Known limit: on macOS the sandbox is a no-op, so this suite proves the
//! ordering, not that Capsicum lets the installed identity through. Real
//! Capsicum is exercised only by step C.3 of
//! `docs/runbooks/mcp_hop2_relay_smoke_test.md` on FreeBSD staging.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use shared::ipc::{IpcChannel, IpcError, clear_cloexec, socketpair_for_fd_passing};
use shared::messages::{ControlMessage, Message, SensitiveString, ServiceStats};
use shared::session_token::TokenIssuerKey;

/// One step of a running leaf (a Pong, a tunnel close, an exit). Under
/// a loaded machine a step can take seconds; none takes a minute.
const BOOT: Duration = Duration::from_secs(60);

/// From `spawn` to the leaf's first log line. On macOS the first exec of
/// a freshly linked binary waits for the system's code assessment, which
/// a loaded machine (a parallel build) stretches past 20 s; the leaf has
/// not run a line of its own by then. Its identity wait (30 s) starts
/// only once it runs, so this wait is separate and generous.
const START: Duration = Duration::from_secs(180);

/// The leaf's first log line (`main` before anything else).
const STARTING: &str = "vauban-proxy-mcp starting";

/// Serializes "create the pipes, fork, exec" across the threads of this
/// test binary.
///
/// macOS has no `pipe2(2)`: `IpcChannel::pair` and the pipe that
/// `Command::spawn` uses to report an exec failure are both created
/// with `pipe()` and only then marked close-on-exec. A fork from another
/// thread in between hands that descriptor, still inheritable, to an
/// unrelated leaf. The leaf keeps it open for its whole life, so the
/// `spawn()` that owns the pipe does not return until that leaf exits
/// (30 s, its identity timeout) and every boot deadline is missed.
/// The supervisor forks from a single thread and is not exposed.
static SPAWN: Mutex<()> = Mutex::new(());

struct LeafHarness {
    child: Child,
    sup: IpcChannel,
    data: IpcChannel,
    web: Option<IpcChannel>,
    _others: Vec<IpcChannel>,
    _fd_socket: OwnedFd,
    dir: tempfile::TempDir,
}

/// The pipes and settings the fake supervisor hands the leaf. The
/// default is the minimal supervised boot (supervisor, data, access,
/// FD passing, token key); each field takes one of them away or adds an
/// optional edge.
#[derive(Default)]
struct Topology {
    no_supervisor: bool,
    no_data: bool,
    no_access: bool,
    no_fd_socket: bool,
    no_token_key: bool,
    web: bool,
    vault: bool,
    audit: bool,
    /// Vault "pipes" that are directories: the leaf cannot watch them.
    vault_unwatchable: bool,
    /// Extra variables, set after the pipes (they win over them).
    env: Vec<(&'static str, &'static str)>,
}

impl LeafHarness {
    fn spawn() -> Self {
        Self::spawn_with(Topology::default())
    }

    fn spawn_with(topo: Topology) -> Self {
        // A panic while holding the lock (a failed spawn) must not turn
        // every other test into a poisoned-lock failure.
        let spawn_lock = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        let (sup, sup_leaf) = IpcChannel::pair().unwrap();
        let (data, data_leaf) = IpcChannel::pair().unwrap();
        let (fd_socket, fd_socket_leaf) = socketpair_for_fd_passing().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let recordings = dir.path().join("recordings");
        std::fs::create_dir_all(&recordings).unwrap();
        let log = File::create(dir.path().join("leaf.log")).unwrap();

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vauban-proxy-mcp"));
        cmd.env_clear()
            .env("NO_COLOR", "1")
            .env("VAUBAN_RECORDING_STORAGE_PATH", &recordings);
        // Under `cargo llvm-cov` the leaf writes its profile where the
        // run collects them; without this its boot is never measured.
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            cmd.env("LLVM_PROFILE_FILE", profile);
        }
        let mut inherited: Vec<RawFd> = Vec::new();
        let mut leaf_ends: Vec<IpcChannel> = Vec::new();
        let mut others: Vec<IpcChannel> = Vec::new();
        let mut give = |cmd: &mut Command, read: &str, write: &str, leaf: IpcChannel| {
            cmd.env(read, leaf.read_fd().to_string())
                .env(write, leaf.write_fd().to_string());
            inherited.extend([leaf.read_fd(), leaf.write_fd()]);
            leaf_ends.push(leaf);
        };
        if !topo.no_supervisor {
            give(&mut cmd, "VAUBAN_IPC_READ", "VAUBAN_IPC_WRITE", sup_leaf);
        }
        if !topo.no_data {
            give(
                &mut cmd,
                "VAUBAN_WEB_DATA_IPC_READ",
                "VAUBAN_WEB_DATA_IPC_WRITE",
                data_leaf,
            );
        }
        if !topo.no_access {
            let (access, access_leaf) = IpcChannel::pair().unwrap();
            give(
                &mut cmd,
                "VAUBAN_ACCESS_IPC_READ",
                "VAUBAN_ACCESS_IPC_WRITE",
                access_leaf,
            );
            others.push(access);
        }
        let mut web = None;
        if topo.web {
            let (ours, leaf) = IpcChannel::pair().unwrap();
            give(
                &mut cmd,
                "VAUBAN_WEB_IPC_READ",
                "VAUBAN_WEB_IPC_WRITE",
                leaf,
            );
            web = Some(ours);
        }
        if topo.vault {
            let (ours, leaf) = IpcChannel::pair().unwrap();
            give(
                &mut cmd,
                "VAUBAN_VAULT_IPC_READ",
                "VAUBAN_VAULT_IPC_WRITE",
                leaf,
            );
            others.push(ours);
        }
        if topo.audit {
            let (ours, leaf) = IpcChannel::pair().unwrap();
            give(
                &mut cmd,
                "VAUBAN_AUDIT_IPC_READ",
                "VAUBAN_AUDIT_IPC_WRITE",
                leaf,
            );
            others.push(ours);
        }
        let mut dirs: Vec<File> = Vec::new();
        if topo.vault_unwatchable {
            for name in ["VAUBAN_VAULT_IPC_READ", "VAUBAN_VAULT_IPC_WRITE"] {
                let d = File::open(dir.path()).unwrap();
                cmd.env(name, d.as_raw_fd().to_string());
                inherited.push(d.as_raw_fd());
                dirs.push(d);
            }
        }
        if !topo.no_fd_socket {
            cmd.env(
                "VAUBAN_FD_PASSING_SOCKET",
                fd_socket_leaf.as_raw_fd().to_string(),
            );
            inherited.push(fd_socket_leaf.as_raw_fd());
        }
        if !topo.no_token_key {
            cmd.env(
                "VAUBAN_SESSION_TOKEN_VERIFYING_KEY",
                TokenIssuerKey::generate()
                    .unwrap()
                    .verifying_key()
                    .to_base64(),
            );
        }
        for (name, value) in &topo.env {
            cmd.env(name, value);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log));
        // SAFETY: the closure only calls fcntl(2) on fds owned by this
        // process; it does not allocate on the success path.
        unsafe {
            cmd.pre_exec(move || {
                for &fd in &inherited {
                    clear_cloexec(fd)
                        .map_err(|_| std::io::Error::from(std::io::ErrorKind::Other))?;
                }
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap();
        drop((leaf_ends, fd_socket_leaf, dirs));
        drop(spawn_lock);
        let mut leaf = Self {
            child,
            sup,
            data,
            web,
            _others: others,
            _fd_socket: fd_socket,
            dir,
        };
        leaf.wait_started();
        leaf
    }

    /// Wait until the leaf has run its first line (or exited).
    fn wait_started(&mut self) {
        let deadline = Instant::now() + START;
        while Instant::now() < deadline {
            if self.log().contains(STARTING) || self.child.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("the leaf did not start within {START:?}\n{}", self.log());
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.log_path()).unwrap_or_default()
    }

    fn log_path(&self) -> PathBuf {
        self.dir.path().join("leaf.log")
    }

    fn ping(&self, seq: u64) {
        self.sup
            .send(&Message::Control(ControlMessage::Ping { seq }))
            .unwrap();
    }

    fn provision(&self, cert_der: Vec<u8>, key_pem: String) {
        self.sup
            .send(&Message::McpTunnelIdentityProvision {
                cert_der,
                key_pem: SensitiveString::new(key_pem),
            })
            .unwrap();
    }

    /// Next Pong for `seq`; other supervisor traffic is skipped.
    fn pong(&mut self, seq: u64, wait: Duration) -> Option<ServiceStats> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            match self.sup.try_recv() {
                Ok(Message::Control(ControlMessage::Pong { seq: s, stats })) if s == seq => {
                    return Some(stats);
                }
                Ok(_) => {}
                Err(IpcError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if self.child.try_wait().ok().flatten().is_some() {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn tunnel_close(&self, tunnel_id: u64, wait: Duration) -> Option<String> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            match self.data.try_recv() {
                Ok(Message::McpTunnelClose {
                    tunnel_id: t,
                    reason,
                }) if t == tunnel_id => {
                    return Some(reason);
                }
                Ok(_) => {}
                Err(IpcError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn wait_exit(&mut self, wait: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for LeafHarness {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn identity(matching: bool) -> (Vec<u8>, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["vauban-proxy-mcp.internal".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pem = if matching {
        key.serialize_pem()
    } else {
        rcgen::KeyPair::generate().unwrap().serialize_pem()
    };
    (cert.der().to_vec(), pem)
}

/// Full happy boot: wait loop, identity, main loop, a tunnel that reaches
/// the TLS stage, then a clean shutdown.
fn boot_and_serve(leaf: &mut LeafHarness) {
    leaf.ping(1);
    let early = leaf
        .pong(1, BOOT)
        .unwrap_or_else(|| panic!("no pre-identity Pong\n{}", leaf.log()));
    assert_eq!(early.requests_processed, 0, "answered by the wait loop");

    let (cert, key) = identity(true);
    leaf.provision(cert, key);
    leaf.ping(2);
    let main_loop = leaf
        .pong(2, BOOT)
        .unwrap_or_else(|| panic!("no main-loop Pong\n{}", leaf.log()));
    assert!(
        main_loop.requests_processed >= 1,
        "Ping 2 must reach the main control loop: {main_loop:?}"
    );

    leaf.data
        .send(&Message::McpTunnelOpen {
            tunnel_id: 41,
            client_ip: "203.0.113.9".into(),
        })
        .unwrap();
    leaf.data
        .send(&Message::McpTunnelData {
            tunnel_id: 41,
            data: b"this is not a TLS ClientHello\r\n\r\n".to_vec(),
        })
        .unwrap();
    let reason = leaf
        .tunnel_close(41, BOOT)
        .unwrap_or_else(|| panic!("tunnel 41 never closed\n{}", leaf.log()));
    assert_ne!(
        reason, "no_identity",
        "identity must be live before serving"
    );
    assert!(!reason.starts_with("max_tunnels"), "{reason}");

    let log = leaf.log();
    let installed = log
        .find("MCP tunnel identity installed before the sandbox")
        .unwrap_or_else(|| panic!("missing install line\n{log}"));
    let ready = log
        .find("MCP gateway ready")
        .unwrap_or_else(|| panic!("missing ready line\n{log}"));
    assert!(
        installed < ready,
        "identity must land before the gateway is ready\n{log}"
    );

    leaf.sup
        .send(&Message::Control(ControlMessage::Shutdown))
        .unwrap();
    let status = leaf
        .wait_exit(BOOT)
        .unwrap_or_else(|| panic!("leaf did not exit on Shutdown\n{}", leaf.log()));
    assert!(status.success(), "{status:?}\n{}", leaf.log());
}

#[test]
fn e2e_identity_lands_before_the_first_main_loop_pong() {
    let mut leaf = LeafHarness::spawn();
    boot_and_serve(&mut leaf);
}

#[test]
fn attack_forged_identity_is_refused_before_serving() {
    let mut leaf = LeafHarness::spawn();
    let (cert, wrong_key) = identity(false);
    leaf.provision(cert, wrong_key);
    leaf.ping(9);
    let status = leaf
        .wait_exit(BOOT)
        .unwrap_or_else(|| panic!("forged identity must stop the leaf\n{}", leaf.log()));
    assert!(!status.success(), "{status:?}");
    if let Some(stats) = leaf.pong(9, Duration::from_millis(200)) {
        assert_eq!(stats.requests_processed, 0, "the main loop must never run");
    }
    let log = leaf.log();
    assert!(
        log.contains("MCP tunnel identity required before the sandbox"),
        "{log}"
    );
    assert!(
        !log.contains("MCP tunnel identity installed before the sandbox"),
        "{log}"
    );
    assert!(!log.contains("MCP gateway ready"), "{log}");
}

#[test]
fn missing_identity_never_reaches_the_main_loop() {
    let mut leaf = LeafHarness::spawn();
    for seq in 1..=3 {
        leaf.ping(seq);
        let stats = leaf
            .pong(seq, BOOT)
            .unwrap_or_else(|| panic!("no Pong {seq}\n{}", leaf.log()));
        assert_eq!(stats.requests_processed, 0, "still in the wait loop");
    }
    assert!(!leaf.log().contains("MCP gateway ready"));
}

#[test]
fn battle_four_leaves_boot_in_parallel() {
    let barrier = Arc::new(Barrier::new(4));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut leaf = LeafHarness::spawn();
                barrier.wait();
                boot_and_serve(&mut leaf);
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
}

/// Boot with every optional edge a supervisor hands the leaf: web (it
/// announces itself there first), vault and audit. It serves and shuts
/// down like the minimal boot.
#[test]
fn e2e_full_topology_boots_announces_itself_to_web_and_serves() {
    let mut leaf = LeafHarness::spawn_with(Topology {
        web: true,
        vault: true,
        audit: true,
        ..Topology::default()
    });
    boot_and_serve(&mut leaf);
    let web = leaf.web.as_ref().unwrap();
    let deadline = Instant::now() + BOOT;
    loop {
        match web.try_recv() {
            Ok(Message::McpProxyReady) => break,
            Ok(other) => panic!("first web message must be McpProxyReady: {other:?}"),
            Err(IpcError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "no McpProxyReady\n{}",
                    leaf.log()
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("web channel: {e}\n{}", leaf.log()),
        }
    }
    let log = leaf.log();
    assert!(
        log.contains("Vault decrypt-only IPC client initialised"),
        "{log}"
    );
    assert!(log.contains("Audit IPC channel attached"), "{log}");
    assert!(log.contains("Web IPC channel attached"), "{log}");
}

/// The leaf stops on its own when the supervisor goes away: no orphan
/// gateway keeps serving without its parent.
#[test]
fn the_leaf_exits_when_its_supervisor_goes_away() {
    let mut leaf = LeafHarness::spawn();
    let (cert, key) = identity(true);
    leaf.provision(cert, key);
    leaf.ping(1);
    let stats = leaf
        .pong(1, BOOT)
        .unwrap_or_else(|| panic!("no Pong\n{}", leaf.log()));
    if stats.requests_processed == 0 {
        // Answered by the identity wait: the next one is the main loop's.
        leaf.ping(2);
        let stats = leaf
            .pong(2, BOOT)
            .unwrap_or_else(|| panic!("no main-loop Pong\n{}", leaf.log()));
        assert!(stats.requests_processed >= 1, "{stats:?}");
    }
    leaf.sup = IpcChannel::pair().unwrap().0;
    let status = leaf
        .wait_exit(BOOT)
        .unwrap_or_else(|| panic!("leaf outlived its supervisor\n{}", leaf.log()));
    assert!(status.success(), "{status:?}\n{}", leaf.log());
    let log = leaf.log();
    assert!(
        log.contains("Supervisor connection closed, exiting"),
        "{log}"
    );
}

/// A supervisor that goes away before it hands the identity stops the
/// leaf in its pre-sandbox wait: it never serves without an identity.
#[test]
fn a_supervisor_gone_before_the_identity_stops_the_leaf() {
    let mut leaf = LeafHarness::spawn();
    leaf.sup = IpcChannel::pair().unwrap().0;
    let status = leaf
        .wait_exit(BOOT)
        .unwrap_or_else(|| panic!("leaf kept waiting\n{}", leaf.log()));
    assert!(!status.success(), "{status:?}");
    let log = leaf.log();
    assert!(
        log.contains("MCP tunnel identity required before the sandbox"),
        "{log}"
    );
    assert!(!log.contains("MCP gateway ready"), "{log}");
}

/// The leaf exits with a failure, naming why, before it serves anything.
fn assert_refuses_to_start(topo: Topology, why: &str) {
    let mut leaf = LeafHarness::spawn_with(topo);
    let status = leaf
        .wait_exit(BOOT)
        .unwrap_or_else(|| panic!("leaf started without {why}\n{}", leaf.log()));
    assert!(!status.success(), "{status:?}");
    let log = leaf.log();
    assert!(log.contains(why), "expected {why:?}\n{log}");
    assert!(!log.contains("MCP gateway ready"), "{log}");
}

#[test]
fn attack_supervised_boot_without_a_data_pipe_is_refused() {
    // Unparsable descriptors count as absent, for every pipe.
    assert_refuses_to_start(
        Topology {
            env: vec![
                ("VAUBAN_WEB_DATA_IPC_READ", "not-a-fd"),
                ("VAUBAN_WEB_IPC_READ", "not-a-fd"),
                ("VAUBAN_WEB_IPC_WRITE", "1"),
            ],
            ..Topology::default()
        },
        "MCP data pipe required under supervisor",
    );
}

#[test]
fn attack_supervised_boot_without_the_token_key_is_refused() {
    assert_refuses_to_start(
        Topology {
            no_token_key: true,
            ..Topology::default()
        },
        "VAUBAN_SESSION_TOKEN_VERIFYING_KEY required under supervisor",
    );
}

#[test]
fn attack_supervised_boot_without_access_is_refused() {
    assert_refuses_to_start(
        Topology {
            no_access: true,
            ..Topology::default()
        },
        "AccessGuard required under supervisor",
    );
}

#[test]
fn attack_supervised_boot_without_the_recording_lease_is_refused() {
    assert_refuses_to_start(
        Topology {
            no_fd_socket: true,
            // An unparsable audit pipe counts as absent.
            env: vec![
                ("VAUBAN_AUDIT_IPC_READ", "not-a-fd"),
                ("VAUBAN_AUDIT_IPC_WRITE", "1"),
            ],
            ..Topology::default()
        },
        "recording FD lease required under supervisor",
    );
}

#[test]
fn attack_web_only_boot_without_fd_passing_is_refused() {
    assert_refuses_to_start(
        Topology {
            no_supervisor: true,
            no_fd_socket: true,
            web: true,
            ..Topology::default()
        },
        "FD passing socket required under supervisor",
    );
}

#[test]
fn attack_web_only_boot_without_the_supervisor_channel_is_refused() {
    // An unparsable supervisor pipe counts as no supervisor.
    assert_refuses_to_start(
        Topology {
            web: true,
            env: vec![("VAUBAN_IPC_READ", "not-a-fd")],
            ..Topology::default()
        },
        "supervisor channel required before the sandbox",
    );
}

#[test]
fn attack_supervised_boot_with_no_data_pipe_at_all_is_refused() {
    assert_refuses_to_start(
        Topology {
            no_data: true,
            ..Topology::default()
        },
        "MCP data pipe required under supervisor",
    );
}

/// A vault channel the leaf cannot watch does not stop it: it serves
/// without credential decryption (opens that need a secret fail closed).
#[test]
fn an_unwatchable_vault_channel_leaves_the_leaf_serving_without_decryption() {
    let mut leaf = LeafHarness::spawn_with(Topology {
        vault_unwatchable: true,
        ..Topology::default()
    });
    boot_and_serve(&mut leaf);
    let log = leaf.log();
    assert!(
        log.contains("Failed to initialise Vault IPC client"),
        "{log}"
    );
    assert!(
        !log.contains("Vault decrypt-only IPC client initialised"),
        "{log}"
    );
}
