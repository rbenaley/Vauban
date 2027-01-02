//! End-to-end bench of the SFTP listener.
//!
//! Three real parties on loopback sockets:
//!
//! - a client: russh, and the SFTP client of the `russh-sftp` crate;
//! - the listener under test, served on a real TCP socket;
//! - a fake target: a russh sshd with an in-memory SFTP server.
//!
//! The rest of the appliance (vauban-access, the supervisor, the vault,
//! vauban-web, vauban-audit) is the [`TestBackend`] double.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::ssh_key::Algorithm;
use russh::keys::{PrivateKey, PublicKeyBase64};
use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler, Msg, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use secrecy::SecretString;
use shared::messages::{Message, SftpCloseCause, SftpMandateResolution};
use shared::sftp_mandate::{format_secret, hash_secret};
use tokio::net::TcpListener;
use vauban_proxy_ssh::session::{
    AuthenticatedConnect, DirectFallback, SshCredential, connect_authenticated,
};
use vauban_proxy_ssh::sftp::journal::Sink;
use vauban_proxy_ssh::sftp::server::{Backend, Listener, NotAuthenticated, TargetHandle};

pub const TARGET_USER: &str = "deploy";
pub const TARGET_PASSWORD: &str = "target-password";

pub fn fresh_key() -> PrivateKey {
    PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::UnwrapErr(getrandom::SysRng),
        Algorithm::Ed25519,
    )
    .expect("Ed25519 key generation")
}

pub fn pinned(key: &PrivateKey) -> String {
    format!("ssh-ed25519 {}", key.public_key().public_key_base64())
}

// ---------------------------------------------------------------------
// Fake target
// ---------------------------------------------------------------------

/// In-memory file system of a fake target, and what it was asked.
#[derive(Default)]
pub struct TargetState {
    pub files: Mutex<BTreeMap<String, Vec<u8>>>,
    pub dirs: Mutex<Vec<String>>,
    pub shell_requests: AtomicUsize,
    pub exec_requests: AtomicUsize,
    pub pty_requests: AtomicUsize,
    pub sftp_channels: AtomicUsize,
    pub auth_attempts: AtomicUsize,
    /// Handles of the SSH sessions the target serves.
    pub sessions: Mutex<Vec<russh::server::Handle>>,
}

impl TargetState {
    pub fn file(&self, path: &str) -> Option<Vec<u8>> {
        self.files.lock().unwrap().get(path).cloned()
    }

    /// The target drops every connection, as a host that reboots.
    pub async fn drop_connections(&self) {
        let sessions: Vec<russh::server::Handle> =
            self.sessions.lock().unwrap().drain(..).collect();
        for session in sessions {
            let _ = session
                .disconnect(
                    russh::Disconnect::ByApplication,
                    String::new(),
                    String::new(),
                )
                .await;
        }
    }

    pub fn put(&self, path: &str, content: &[u8]) {
        self.files
            .lock()
            .unwrap()
            .insert(path.to_string(), content.to_vec());
    }
}

pub struct FakeTarget {
    pub addr: SocketAddr,
    pub state: Arc<TargetState>,
    pub host_key_pin: String,
}

struct TargetSsh {
    state: Arc<TargetState>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl ServerHandler for TargetSsh {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.state.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if user == TARGET_USER && password == TARGET_PASSWORD {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.pty_requests.fetch_add(1, Ordering::SeqCst);
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.shell_requests.fetch_add(1, Ordering::SeqCst);
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.exec_requests.fetch_add(1, Ordering::SeqCst);
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(channel) = self.channels.remove(&channel_id)
        {
            self.state.sftp_channels.fetch_add(1, Ordering::SeqCst);
            session.channel_success(channel_id)?;
            let fs = MemoryFs {
                state: Arc::clone(&self.state),
                handles: HashMap::new(),
                next: 0,
            };
            russh_sftp::server::run(channel.into_stream(), fs).await;
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }
}

enum Open {
    File(String),
    Dir { path: String, listed: bool },
}

struct MemoryFs {
    state: Arc<TargetState>,
    handles: HashMap<Vec<u8>, Open>,
    next: u64,
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

fn text(path: &SftpString) -> String {
    path.to_string_lossy().into_owned()
}

impl MemoryFs {
    fn new_handle(&mut self, open: Open) -> SftpHandle {
        self.next += 1;
        let name = format!("h{}", self.next).into_bytes();
        self.handles.insert(name.clone(), open);
        SftpHandle::from(name)
    }

    fn attrs_of(&self, path: &str) -> Result<FileAttributes, StatusCode> {
        if let Some(content) = self.state.files.lock().unwrap().get(path) {
            let mut attrs = FileAttributes::empty();
            attrs.size = Some(content.len() as u64);
            attrs.permissions = Some(0o100644);
            return Ok(attrs);
        }
        if path == "/" || path == "." || self.state.dirs.lock().unwrap().iter().any(|d| d == path) {
            let mut attrs = FileAttributes::empty();
            attrs.permissions = Some(0o040755);
            return Ok(attrs);
        }
        Err(StatusCode::NoSuchFile)
    }
}

impl russh_sftp::server::Handler for MemoryFs {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let path = text(&filename);
        if path.starts_with("/forbidden") {
            return Err(StatusCode::PermissionDenied);
        }
        {
            let mut files = self.state.files.lock().unwrap();
            let exists = files.contains_key(&path);
            if pflags.contains(OpenFlags::CREATE) {
                if !exists || pflags.contains(OpenFlags::TRUNCATE) {
                    files.insert(path.clone(), Vec::new());
                }
            } else if !exists {
                return Err(StatusCode::NoSuchFile);
            } else if pflags.contains(OpenFlags::TRUNCATE) {
                files.insert(path.clone(), Vec::new());
            }
        }
        Ok(Handle {
            id,
            handle: self.new_handle(Open::File(path)),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.handles.remove(handle.as_bytes());
        Ok(ok(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let Some(Open::File(path)) = self.handles.get(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        let files = self.state.files.lock().unwrap();
        let content = files.get(path).ok_or(StatusCode::NoSuchFile)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= content.len() {
            return Err(StatusCode::Eof);
        }
        let end = content.len().min(start + len as usize);
        Ok(Data {
            id,
            data: content[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let Some(Open::File(path)) = self.handles.get(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        let mut files = self.state.files.lock().unwrap();
        let content = files.entry(path.clone()).or_default();
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if content.len() < start + data.len() {
            content.resize(start + data.len(), 0);
        }
        content[start..start + data.len()].copy_from_slice(&data);
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        Ok(Attrs {
            id,
            attrs: self.attrs_of(&text(&path))?,
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        Ok(Attrs {
            id,
            attrs: self.attrs_of(&text(&path))?,
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let path = match self.handles.get(handle.as_bytes()) {
            Some(Open::File(path)) | Some(Open::Dir { path, .. }) => path.clone(),
            None => return Err(StatusCode::Failure),
        };
        Ok(Attrs {
            id,
            attrs: self.attrs_of(&path)?,
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        _path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let path = text(&path);
        Ok(Handle {
            id,
            handle: self.new_handle(Open::Dir {
                path,
                listed: false,
            }),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let Some(Open::Dir { listed, .. }) = self.handles.get_mut(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        if *listed {
            return Err(StatusCode::Eof);
        }
        *listed = true;
        let files = self.state.files.lock().unwrap();
        Ok(Name {
            id,
            files: files
                .keys()
                .map(|name| File::new(name.trim_start_matches('/'), FileAttributes::dummy()))
                .collect(),
        })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let path = text(&filename);
        if path.starts_with("/forbidden") {
            return Err(StatusCode::PermissionDenied);
        }
        match self.state.files.lock().unwrap().remove(&path) {
            Some(_) => Ok(ok(id)),
            None => Err(StatusCode::NoSuchFile),
        }
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.state.dirs.lock().unwrap().push(text(&path));
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let path = text(&path);
        self.state.dirs.lock().unwrap().retain(|d| *d != path);
        Ok(ok(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let path = text(&path);
        let resolved = if path == "." || path.is_empty() {
            "/".to_string()
        } else {
            path
        };
        Ok(Name {
            id,
            files: vec![File::dummy(resolved)],
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let mut files = self.state.files.lock().unwrap();
        match files.remove(&text(&oldpath)) {
            Some(content) => {
                files.insert(text(&newpath), content);
                Ok(ok(id))
            }
            None => Err(StatusCode::NoSuchFile),
        }
    }
}

pub async fn spawn_target() -> FakeTarget {
    let key = fresh_key();
    let host_key_pin = pinned(&key);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let config = Arc::new(ServerConfig {
        keys: vec![key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let state = Arc::new(TargetState::default());
    let shared = Arc::clone(&state);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = Arc::clone(&config);
            let handler = TargetSsh {
                state: Arc::clone(&shared),
                channels: HashMap::new(),
            };
            let sessions = Arc::clone(&shared);
            tokio::spawn(async move {
                if let Ok(running) = russh::server::run_stream(cfg, stream, handler).await {
                    sessions.sessions.lock().unwrap().push(running.handle());
                    let _ = running.await;
                }
            });
        }
    });
    FakeTarget {
        addr,
        state,
        host_key_pin,
    }
}

// ---------------------------------------------------------------------
// Journal sink
// ---------------------------------------------------------------------

/// A journal in memory, shared with the test.
#[derive(Clone, Default)]
pub struct MemorySink {
    pub bytes: Arc<Mutex<Vec<u8>>>,
    /// Writes fail once this many bytes are stored.
    pub fail_after: Arc<Mutex<Option<usize>>>,
}

impl MemorySink {
    pub fn text(&self) -> String {
        String::from_utf8(self.bytes.lock().unwrap().clone()).unwrap()
    }

    pub fn lines(&self) -> Vec<serde_json::Value> {
        self.text()
            .lines()
            .map(|l| serde_json::from_str(l).expect("journal line is JSON"))
            .collect()
    }

    pub fn packets(&self) -> Vec<String> {
        self.lines()
            .iter()
            .filter_map(|l| l.get("packet").and_then(|p| p.as_str()).map(String::from))
            .collect()
    }

    /// Lines of a packet name.
    pub fn of(&self, packet: &str) -> Vec<serde_json::Value> {
        self.lines()
            .into_iter()
            .filter(|l| l.get("packet").and_then(|p| p.as_str()) == Some(packet))
            .collect()
    }
}

impl Write for MemorySink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut bytes = self.bytes.lock().unwrap();
        if let Some(limit) = *self.fail_after.lock().unwrap()
            && bytes.len() + buf.len() > limit
        {
            return Err(io::Error::other("no space left on device"));
        }
        bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink for MemorySink {
    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------
// Backend double
// ---------------------------------------------------------------------

/// What a mandate of the bench points at.
#[derive(Clone)]
pub struct MandateSpec {
    pub mandate_uuid: String,
    pub target: SocketAddr,
    pub expected_host_key: String,
    pub deadline: Option<i64>,
}

/// Stands for vauban-access, the supervisor, the vault, vauban-web and
/// vauban-audit.
#[derive(Default)]
pub struct TestBackend {
    pub mandates: Mutex<HashMap<[u8; 32], MandateSpec>>,
    /// What the listener asked, in order.
    pub calls: Mutex<Vec<&'static str>>,
    pub reports: Mutex<Vec<Message>>,
    pub recordings: Mutex<Vec<Message>>,
    pub journals: Mutex<HashMap<String, MemorySink>>,
    pub authorized: AtomicBool,
    pub broker_fails: AtomicBool,
    pub lease_fails: AtomicBool,
    /// When set, the target never finishes its authentication.
    pub authenticate_stalls: AtomicBool,
    /// When set, every journal fails once it holds this many bytes.
    pub journal_fail_after: Mutex<Option<usize>>,
    sessions: AtomicUsize,
}

impl TestBackend {
    pub fn new() -> Arc<Self> {
        let backend = Self::default();
        backend.authorized.store(true, Ordering::SeqCst);
        Arc::new(backend)
    }

    /// Issue a mandate for `target` and return its secret.
    pub fn issue(&self, mandate_uuid: &str, target: &FakeTarget) -> String {
        self.issue_spec(MandateSpec {
            mandate_uuid: mandate_uuid.to_string(),
            target: target.addr,
            expected_host_key: target.host_key_pin.clone(),
            deadline: None,
        })
    }

    pub fn issue_spec(&self, spec: MandateSpec) -> String {
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).expect("random");
        let secret = format_secret(&random);
        let hash = hash_secret(&secret).expect("well formed").to_bytes();
        self.mandates.lock().unwrap().insert(hash, spec);
        secret
    }

    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    pub fn count(&self, call: &str) -> usize {
        self.calls().iter().filter(|c| **c == call).count()
    }

    pub fn reports(&self) -> Vec<Message> {
        self.reports.lock().unwrap().clone()
    }

    /// The `SftpSessionClosed` reports received, as `(session, cause)`.
    pub fn closed(&self) -> Vec<(String, SftpCloseCause)> {
        self.reports()
            .into_iter()
            .filter_map(|m| match m {
                Message::SftpSessionClosed {
                    session_id, cause, ..
                } => Some((session_id, cause)),
                _ => None,
            })
            .collect()
    }

    pub fn opened(&self) -> Vec<String> {
        self.reports()
            .into_iter()
            .filter_map(|m| match m {
                Message::SftpSessionOpened { session_id, .. } => Some(session_id),
                _ => None,
            })
            .collect()
    }

    /// Wait until a session reports closed and return its cause.
    pub async fn wait_closed(&self) -> (String, SftpCloseCause) {
        self.wait_closed_n(1).await.pop().expect("one report")
    }

    pub async fn wait_closed_n(&self, n: usize) -> Vec<(String, SftpCloseCause)> {
        for _ in 0..400 {
            let closed = self.closed();
            if closed.len() >= n {
                return closed;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("expected {n} SftpSessionClosed, got {:?}", self.closed());
    }

    pub fn journal(&self, session_id: &str) -> MemorySink {
        self.journals
            .lock()
            .unwrap()
            .get(session_id)
            .cloned()
            .unwrap_or_else(|| panic!("no journal for {session_id}"))
    }
}

#[async_trait::async_trait]
impl Backend for TestBackend {
    async fn resolve(&self, secret_hash: [u8; 32], _peer: IpAddr) -> Option<SftpMandateResolution> {
        self.calls.lock().unwrap().push("resolve");
        let spec = self.mandates.lock().unwrap().get(&secret_hash).cloned()?;
        let n = self.sessions.fetch_add(1, Ordering::SeqCst);
        Some(SftpMandateResolution {
            mandate_uuid: spec.mandate_uuid,
            session_id: format!("00000000-0000-4000-8000-{n:012}"),
            user_uuid: "11111111-1111-4111-8111-111111111111".to_string(),
            asset_uuid: "22222222-2222-4222-8222-222222222222".to_string(),
            asset_host: spec.target.ip().to_string(),
            asset_port: spec.target.port(),
            username: TARGET_USER.to_string(),
            auth_type: "password".to_string(),
            password_ciphertext: Some("v1:ciphertext".to_string()),
            private_key_ciphertext: None,
            passphrase_ciphertext: None,
            expected_host_key: Some(spec.expected_host_key),
            session_token: vec![1, 2, 3],
            connection_deadline: spec.deadline,
        })
    }

    async fn broker_connect(&self, resolution: &SftpMandateResolution) -> Result<OwnedFd, String> {
        self.calls.lock().unwrap().push("broker_connect");
        if self.broker_fails.load(Ordering::SeqCst) {
            return Err("Access denied".to_string());
        }
        // The double is the supervisor: it is the one that connects.
        let stream =
            std::net::TcpStream::connect((resolution.asset_host.as_str(), resolution.asset_port))
                .map_err(|e| e.to_string())?;
        Ok(OwnedFd::from(stream))
    }

    async fn lease_journal(
        &self,
        session_id: &str,
        relative_path: &str,
    ) -> Result<Box<dyn Sink>, String> {
        self.calls.lock().unwrap().push("lease_journal");
        if self.lease_fails.load(Ordering::SeqCst) {
            return Err("recording_path_not_allowed".to_string());
        }
        assert!(
            relative_path.ends_with(&format!("/{session_id}/session.sftp.jsonl")),
            "{relative_path}"
        );
        let sink = MemorySink::default();
        *sink.fail_after.lock().unwrap() = *self.journal_fail_after.lock().unwrap();
        self.journals
            .lock()
            .unwrap()
            .insert(session_id.to_string(), sink.clone());
        Ok(Box::new(sink))
    }

    async fn authenticate(
        &self,
        resolution: &SftpMandateResolution,
        socket: OwnedFd,
    ) -> Result<TargetHandle, NotAuthenticated> {
        self.calls.lock().unwrap().push("authenticate");
        if self.authenticate_stalls.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        // The double is the vault: the ciphertext "decrypts" to this.
        let credential = SshCredential::Password(SecretString::from(TARGET_PASSWORD.to_string()));
        connect_authenticated(AuthenticatedConnect {
            session_id: &resolution.session_id,
            host: &resolution.asset_host,
            port: resolution.asset_port,
            username: &resolution.username,
            credential: &credential,
            expected_host_key: resolution.expected_host_key.clone(),
            preconnected_fd: Some(socket),
            direct_fallback: DirectFallback::Refused,
        })
        .await
        .map_err(NotAuthenticated::from)
    }

    async fn still_authorized(&self, _user_uuid: &str, _asset_uuid: &str) -> bool {
        self.calls.lock().unwrap().push("still_authorized");
        self.authorized.load(Ordering::SeqCst)
    }

    fn report(&self, message: Message) {
        self.reports.lock().unwrap().push(message);
    }

    fn recording_end(&self, message: Message) {
        self.recordings.lock().unwrap().push(message);
    }
}

// ---------------------------------------------------------------------
// The bench
// ---------------------------------------------------------------------

pub struct Bench {
    pub listener: Arc<Listener>,
    pub backend: Arc<TestBackend>,
    pub addr: SocketAddr,
    pub host_key_pin: String,
}

impl Bench {
    /// A listener on loopback, with the loopback address announced.
    pub async fn start() -> Self {
        Self::start_with(2, Duration::from_secs(30), true).await
    }

    pub async fn start_with(max_per_mandate: usize, recheck: Duration, announce: bool) -> Self {
        let backend = TestBackend::new();
        let key = fresh_key();
        let host_key_pin = pinned(&key);
        let listener = Listener::with_recheck_interval(
            Arc::clone(&backend) as Arc<dyn Backend>,
            key,
            max_per_mandate,
            recheck,
        );
        let socket = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = socket.local_addr().expect("addr");
        tokio::spawn(Arc::clone(&listener).serve(socket));
        let bench = Self {
            listener,
            backend,
            addr,
            host_key_pin,
        };
        if announce {
            bench.announce("bench");
        }
        bench
    }

    /// Announce the loopback address for `mandate_uuid`, one hour.
    pub fn announce(&self, mandate_uuid: &str) {
        let ends = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 3600;
        assert!(self.listener.announce(mandate_uuid, "127.0.0.1", ends));
    }

    /// A russh client connected to the listener, not authenticated.
    pub async fn connect(&self) -> russh::client::Handle<ClientHandler> {
        let config = Arc::new(russh::client::Config::default());
        russh::client::connect(config, self.addr, ClientHandler::default())
            .await
            .expect("ssh connection to the listener")
    }

    /// Connect and authenticate with a mandate secret.
    pub async fn login(&self, secret: &str) -> russh::client::Handle<ClientHandler> {
        let mut client = self.connect().await;
        let outcome = client
            .authenticate_password("vauban", secret)
            .await
            .expect("authentication exchange");
        assert!(outcome.success(), "the mandate secret must be accepted");
        client
    }

    /// Connect, authenticate and open an SFTP session.
    pub async fn sftp(
        &self,
        secret: &str,
    ) -> (
        russh::client::Handle<ClientHandler>,
        russh_sftp::client::SftpSession,
    ) {
        let client = self.login(secret).await;
        let channel = client
            .channel_open_session()
            .await
            .expect("session channel");
        channel
            .request_subsystem(true, "sftp")
            .await
            .expect("sftp subsystem");
        let sftp = russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .expect("sftp session");
        (client, sftp)
    }
}

/// Client-side russh handler: accepts the listener's host key and
/// remembers it.
#[derive(Default)]
pub struct ClientHandler {
    pub server_key: Arc<Mutex<Option<String>>>,
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let _ = server_public_key;
        Ok(true)
    }
}
