//! Unix pipe IPC utilities with SCM_RIGHTS support for file descriptor passing.

use crate::messages::Message;
use nix::poll::{PollFd, PollFlags, PollTimeout};
use nix::unistd::{pipe, read, write};
use std::io;
use std::os::unix::io::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Maximum message size (256 KiB). Sized for H.264 I-frames which can exceed
/// 128 KiB at very high resolutions (5K+) with complex graphical content.
/// Access service list payloads use IPC pagination so they stay under this cap.
/// Remains a reasonable DoS guard for local IPC.
pub const MAX_MESSAGE_SIZE: usize = 256 * 1024;

/// IPC error types.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Serialization error: {0}")]
    Encode(#[from] bincode::error::EncodeError),

    #[error("Deserialization error: {0}")]
    Decode(#[from] bincode::error::DecodeError),

    #[error("Message too large: {size} bytes (max {MAX_MESSAGE_SIZE})")]
    MessageTooLarge { size: usize },

    #[error("Connection closed")]
    ConnectionClosed,

    #[error("Invalid message header")]
    InvalidHeader,

    /// Nothing of the message was written: the other side reads no more.
    #[error("The other service does not read its pipe")]
    NotRead,
}

/// Result type for IPC operations.
pub type Result<T> = std::result::Result<T, IpcError>;

/// How long the rest of a message may take once it began. The writer writes
/// it in one go: past this it is gone, or stopped in the middle.
pub const MESSAGE_WITHIN: Duration = Duration::from_secs(5);

/// How long a service that serves several others waits for one of them to
/// read its answer.
pub const ANSWER_WITHIN: Duration = Duration::from_secs(2);

/// Size of a mark in a frame.
const MARK: usize = 8;
/// Length of the message, then the mark of the pipe.
const HEADER: usize = 4 + MARK;

/// A bidirectional IPC channel using Unix pipes.
///
/// A frame is the length of the message, the mark of the pipe, the message,
/// and the mark again. A pipe may outlive the process at one of its ends: the
/// next one may then find the end of a message whose beginning was read by the
/// one before, or write after one cut short. Nothing says where the next
/// message begins, and text chosen by a user could be read as one. The mark,
/// drawn by the supervisor for each pipe, tells: a frame without it is never a
/// message, and the channel is lost for good.
pub struct IpcChannel {
    read_fd: OwnedFd,
    write_fd: OwnedFd,
    /// One message at a time: a write larger than the pipe has room for is
    /// made in several, and another thread's would land in the middle.
    writing: std::sync::Mutex<()>,
    mark: u64,
    /// The code this process ends with when it cannot read the pipe any more:
    /// the supervisor then gives both ends a new one. `None` in the supervisor
    /// and in tests: the channel reads as closed.
    lost_exit: Option<i32>,
    unreadable: AtomicBool,
    unwritable: AtomicBool,
    /// The last send was not read in time: the next ones do not wait, until
    /// one enters the pipe.
    unread: AtomicBool,
    /// A send gives up after this; `None`: it waits for the reader.
    send_within: Option<Duration>,
    /// The rest of a message that began is given up after this.
    message_within: Duration,
}

/// A first request id drawn at random, never low. A pipe may outlive the
/// process that asked: counted from 1 again, the ids of the next process would
/// match the answers still on their way to the one before. Not a secret.
#[must_use]
pub fn random_first_id() -> u64 {
    use std::hash::BuildHasher;
    let drawn = std::collections::hash_map::RandomState::new().hash_one(std::process::id());
    // Room to count without wrapping.
    (drawn >> 1) | (1 << 62)
}

/// Room left in a message beside a page: its header and its ids.
const PAGE_MARGIN: usize = 1024;

/// The size of `value` in a message; `usize::MAX` when it has none.
pub(crate) fn encoded_len<T: serde::Serialize>(value: &T) -> usize {
    bincode::serde::encode_to_vec(value, bincode::config::standard())
        .map_or(usize::MAX, |bytes| bytes.len())
}

/// Whether `msg` may be sent at all.
pub fn fits(msg: &Message) -> Result<()> {
    let size = encoded_len(msg);
    if size > MAX_MESSAGE_SIZE {
        return Err(IpcError::MessageTooLarge { size });
    }
    Ok(())
}

/// The first of `items` that fit in one message, and whether more follow:
/// the reader asks for the next page from the number it received. At least
/// one item is kept: an empty page would end the list.
pub fn page_that_fits<T: serde::Serialize>(
    mut items: Vec<T>,
    has_more: bool,
) -> crate::messages::IpcPage<T> {
    let mut size = 2 * PAGE_MARGIN;
    let kept = items
        .iter()
        .take_while(|item| {
            size = size.saturating_add(encoded_len(item));
            size <= MAX_MESSAGE_SIZE
        })
        .count()
        .max(1);
    let cut = kept < items.len();
    items.truncate(kept);
    crate::messages::IpcPage {
        items,
        has_more: has_more || cut,
    }
}

impl IpcChannel {
    /// Create a new IPC channel from existing file descriptors.
    ///
    /// # Safety
    /// The caller must ensure the file descriptors are valid and owned.
    pub unsafe fn from_raw_fds(read_fd: RawFd, write_fd: RawFd) -> Self {
        // SAFETY: Caller guarantees the file descriptors are valid and owned.
        let mut channel = unsafe {
            Self::around(
                OwnedFd::from_raw_fd(read_fd),
                OwnedFd::from_raw_fd(write_fd),
            )
        };
        let given = std::env::var(crate::pipe_store::pipe_env_name(read_fd)).ok();
        if let Some((mark, peer)) = given.as_deref().and_then(crate::pipe_store::parse_pipe_env) {
            channel.mark = mark;
            channel.lost_exit = Some(crate::pipe_store::exit_code_for_lost_pipe(peer));
        }
        channel
    }

    fn around(read_fd: OwnedFd, write_fd: OwnedFd) -> Self {
        Self {
            read_fd,
            write_fd,
            writing: std::sync::Mutex::new(()),
            mark: 0,
            lost_exit: None,
            unreadable: AtomicBool::new(false),
            unwritable: AtomicBool::new(false),
            unread: AtomicBool::new(false),
            send_within: None,
            message_within: MESSAGE_WITHIN,
        }
    }

    /// From now on the rest of a message that began is waited for `within` at
    /// most, for a loop that serves others.
    pub fn limit_reads(&mut self, within: Duration) {
        self.message_within = within;
    }

    /// From now on a send waits `within` at most for room in the pipe, so a
    /// service that reads no more never stops the one that writes to it.
    pub fn limit_sends(&mut self, within: Duration) -> Result<()> {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        let flags = fcntl(&self.write_fd, FcntlArg::F_GETFL).map_err(|e| IpcError::Io(e.into()))?;
        let flags = OFlag::from_bits_retain(flags) | OFlag::O_NONBLOCK;
        fcntl(&self.write_fd, FcntlArg::F_SETFL(flags)).map_err(|e| IpcError::Io(e.into()))?;
        self.send_within = Some(within);
        Ok(())
    }

    /// Nothing read from this pipe can be trusted any more.
    fn lost(&self, why: &str) -> IpcError {
        tracing::error!(fd = self.read_fd(), "IPC pipe unreadable: {why}");
        if let Some(code) = self.lost_exit {
            std::process::exit(code);
        }
        self.unreadable.store(true, Ordering::SeqCst);
        IpcError::ConnectionClosed
    }

    /// Create a pair of connected IPC channels.
    ///
    /// Returns (parent_channel, child_channel).
    /// Both channels have their read file descriptors set to non-blocking mode
    /// to support `try_recv()`.
    ///
    /// # Invariant INV-1 (creation, fail-closed)
    ///
    /// Every file descriptor produced by this function carries `FD_CLOEXEC`.
    /// No code path may create an IPC pipe that is inheritable across
    /// `execv` by default: a forked-and-exec'd child only keeps the pipe
    /// ends that the supervisor explicitly re-enables via [`clear_cloexec`]
    /// (post-fork, pre-exec). A forgotten descriptor therefore closes
    /// itself at exec instead of leaking to a foreign service (VAU-005).
    ///
    /// Note: `pipe()` + `fcntl(F_SETFD)` is used instead of `pipe2(O_CLOEXEC)`
    /// because macOS (dev platform) has no `pipe2(2)`. The subsequent
    /// `F_SETFL(O_NONBLOCK)` only touches the file *status* flags, never the
    /// *fd* flags, so `FD_CLOEXEC` survives.
    pub fn pair() -> Result<(Self, Self)> {
        use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};

        // Create two pipes: one for each direction
        // nix::unistd::pipe() returns (read_fd, write_fd) as OwnedFd
        let (p2c_read, p2c_write) = pipe().map_err(|e| IpcError::Io(e.into()))?;
        let (c2p_read, c2p_write) = pipe().map_err(|e| IpcError::Io(e.into()))?;

        // INV-1: every IPC pipe end is FD_CLOEXEC at creation (fail-closed).
        for fd in [&p2c_read, &p2c_write, &c2p_read, &c2p_write] {
            fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(|e| IpcError::Io(e.into()))?;
        }

        // Set read file descriptors to non-blocking mode for try_recv() support
        fcntl(&p2c_read, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))
            .map_err(|e| IpcError::Io(e.into()))?;
        fcntl(&c2p_read, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))
            .map_err(|e| IpcError::Io(e.into()))?;

        // Parent reads from child_to_parent, writes to parent_to_child
        // Child reads from parent_to_child, writes to child_to_parent
        let parent_channel = Self::around(c2p_read, p2c_write);
        let child_channel = Self::around(p2c_read, c2p_write);

        Ok((parent_channel, child_channel))
    }

    /// Get the read file descriptor (for use with poll/kqueue).
    pub fn read_fd(&self) -> RawFd {
        self.read_fd.as_raw_fd()
    }

    /// Get the write file descriptor (for use with poll/kqueue).
    pub fn write_fd(&self) -> RawFd {
        self.write_fd.as_raw_fd()
    }

    /// Send a message through the channel.
    pub fn send(&self, msg: &Message) -> Result<()> {
        self.send_for(msg, self.send_within)
    }

    /// [`Self::send`], with another wait than the one of
    /// [`Self::limit_sends`]: a service that starts reads its first messages
    /// late.
    pub fn send_waiting(&self, msg: &Message, within: Duration) -> Result<()> {
        self.send_for(msg, Some(within))
    }

    fn send_for(&self, msg: &Message, within: Option<Duration>) -> Result<()> {
        let data = bincode::serde::encode_to_vec(msg, bincode::config::standard())?;

        if data.len() > MAX_MESSAGE_SIZE {
            return Err(IpcError::MessageTooLarge { size: data.len() });
        }

        let mark = self.mark.to_le_bytes();
        let mut buffer = Vec::with_capacity(HEADER + data.len() + MARK);
        buffer.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buffer.extend_from_slice(&mark);
        buffer.extend_from_slice(&data);
        buffer.extend_from_slice(&mark);

        let _turn = self.writing.lock().unwrap_or_else(|p| p.into_inner());
        if self.unwritable.load(Ordering::SeqCst) {
            return Err(IpcError::ConnectionClosed);
        }
        // Waited for once, not once for each of what is still to be said: a
        // service that reads no more would otherwise hold the writer as long
        // as it has answers to give.
        if within.is_some() && self.unread.load(Ordering::SeqCst) {
            let now = Some(Instant::now());
            if ready(
                std::os::fd::AsFd::as_fd(&self.write_fd),
                PollFlags::POLLOUT,
                now,
            )
            .is_err()
            {
                return Err(IpcError::NotRead);
            }
        }
        let until = within.map(|within| Instant::now() + within);
        let sent = write_all_fd(self.write_fd.as_raw_fd(), &buffer, until);
        let unread = matches!(sent, Err(IpcError::NotRead));
        self.unread.store(unread, Ordering::SeqCst);
        // Cut short, it would be read with the next one.
        if sent.is_err() && !unread {
            self.unwritable.store(true, Ordering::SeqCst);
        }
        sent
    }

    /// Receive a message from the channel (blocking).
    pub fn recv(&self) -> Result<Message> {
        self.read_message(true)
    }

    /// Try to receive a message without blocking.
    ///
    /// Returns `Err(IpcError::Io)` with `WouldBlock` kind if no data is available.
    /// The file descriptor must be in non-blocking mode for this to work correctly.
    pub fn try_recv(&self) -> Result<Message> {
        self.read_message(false)
    }

    fn read_message(&self, wait: bool) -> Result<Message> {
        if self.unreadable.load(Ordering::SeqCst) {
            return Err(IpcError::ConnectionClosed);
        }
        let fd = self.read_fd.as_raw_fd();
        let mut header = [0u8; HEADER];
        let begun = read_first(fd, &mut header, wait)?;
        let until = Instant::now() + self.message_within;
        self.read_rest(&mut header[begun..], until)?;

        let (len, mark) = header.split_at(4);
        let len = len
            .iter()
            .rev()
            .fold(0usize, |n, b| (n << 8) | usize::from(*b));
        if mark != self.mark.to_le_bytes() {
            return Err(self.lost("a message does not begin where it should"));
        }
        if len > MAX_MESSAGE_SIZE {
            self.lost("a message is announced larger than any");
            return Err(IpcError::MessageTooLarge { size: len });
        }
        if len == 0 {
            self.lost("an empty message is announced");
            return Err(IpcError::InvalidHeader);
        }

        let mut data = vec![0u8; len + MARK];
        self.read_rest(&mut data, until)?;
        if data[len..] != self.mark.to_le_bytes() {
            return Err(self.lost("a message does not end where it should"));
        }
        let (msg, _): (Message, _) =
            bincode::serde::decode_from_slice(&data[..len], bincode::config::standard())?;
        Ok(msg)
    }

    /// The rest of a message that began.
    fn read_rest(&self, buf: &mut [u8], until: Instant) -> Result<()> {
        match read_until(self.read_fd.as_raw_fd(), buf, until) {
            Err(IpcError::Io(e)) if e.kind() == io::ErrorKind::TimedOut => {
                Err(self.lost("a message began and never ended"))
            }
            other => other,
        }
    }
}

/// Make a file descriptor inheritable across `execv` (clears `FD_CLOEXEC`).
///
/// # Invariant INV-2 (single door)
///
/// This is the ONLY function allowed to make an IPC file descriptor
/// inheritable across `execv`. It must be called exclusively by the
/// supervisor's `spawn_child`, post-`fork()` and pre-`execv()`, on the
/// minimal allowlist of descriptors destined for THAT child (its
/// supervisor channel, its topology pipe ends, its FD-passing socket,
/// its declared inheritable FDs). Calling it anywhere else re-opens the
/// VAU-005 cross-service FD leak; the supervisor pin test
/// `single_door_no_raw_fsetfd_empty_outside_clear_cloexec` enforces this.
///
/// Async-signal-safety: this function only performs a single `fcntl(2)`
/// call (no allocation), so it is safe to call between `fork` and `exec`.
pub fn clear_cloexec(fd: RawFd) -> Result<()> {
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};

    // SAFETY: We borrow the fd for the duration of this function.
    // The caller ensures the fd is valid.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    fcntl(borrowed, FcntlArg::F_SETFD(FdFlag::empty())).map_err(|e| IpcError::Io(e.into()))?;
    Ok(())
}

/// Wait for `fd` to be ready, until `until` at most.
fn ready(fd: BorrowedFd<'_>, for_what: PollFlags, until: Option<Instant>) -> Result<()> {
    loop {
        let wait = match until {
            None => PollTimeout::NONE,
            Some(until) => {
                let left = until.saturating_duration_since(Instant::now());
                // Rounded up: a wait of zero would turn without end.
                PollTimeout::try_from(left.as_millis().saturating_add(1))
                    .unwrap_or(PollTimeout::MAX)
            }
        };
        match nix::poll::poll(&mut [PollFd::new(fd, for_what)], wait) {
            Ok(0) if until.is_some_and(|until| Instant::now() >= until) => {
                return Err(IpcError::Io(io::ErrorKind::TimedOut.into()));
            }
            Ok(0) | Err(nix::errno::Errno::EINTR) => {}
            Ok(_) => return Ok(()),
            Err(e) => return Err(IpcError::Io(e.into())),
        }
    }
}

/// Write all bytes to a file descriptor. [`IpcError::NotRead`]: the time is
/// over and not one was written.
fn write_all_fd(fd: RawFd, mut buf: &[u8], until: Option<Instant>) -> Result<()> {
    // SAFETY: We borrow the fd for the duration of this function.
    // The caller ensures the fd is valid.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    let whole = buf.len();

    while !buf.is_empty() {
        match write(borrowed, buf) {
            Ok(0) => return Err(IpcError::ConnectionClosed),
            Ok(n) => buf = &buf[n..],
            Err(nix::errno::Errno::EINTR) => continue,
            Err(nix::errno::Errno::EAGAIN) => {
                match ready(borrowed, PollFlags::POLLOUT, until) {
                    Err(IpcError::Io(e)) if e.kind() == io::ErrorKind::TimedOut => {
                        return Err(if buf.len() == whole {
                            IpcError::NotRead
                        } else {
                            IpcError::ConnectionClosed
                        });
                    }
                    other => other?,
                }
                // Room for a few bytes only: a pipe says it is ready from
                // `PIPE_BUF` on, and a long message goes in by pieces.
            }
            Err(e) => return Err(IpcError::Io(e.into())),
        }
    }
    Ok(())
}

/// The first bytes of a message: how many were read. Without `wait`,
/// `WouldBlock` when there is none.
fn read_first(fd: RawFd, buf: &mut [u8], wait: bool) -> Result<usize> {
    // SAFETY: We borrow the fd for the duration of this function.
    // The caller ensures the fd is valid.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    loop {
        match read(borrowed, buf) {
            Ok(0) => return Err(IpcError::ConnectionClosed),
            Ok(n) => return Ok(n),
            Err(nix::errno::Errno::EINTR) => {}
            Err(nix::errno::Errno::EAGAIN) if wait => ready(borrowed, PollFlags::POLLIN, None)?,
            Err(e) => return Err(IpcError::Io(e.into())),
        }
    }
}

/// Fill `buf`, or `TimedOut` at `until`. Asks before each read: a descriptor
/// that blocks would wait past it.
fn read_until(fd: RawFd, buf: &mut [u8], until: Instant) -> Result<()> {
    // SAFETY: We borrow the fd for the duration of this function.
    // The caller ensures the fd is valid.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    let mut pos = 0;
    while pos < buf.len() {
        ready(borrowed, PollFlags::POLLIN, Some(until))?;
        match read(borrowed, &mut buf[pos..]) {
            Ok(0) => return Err(IpcError::ConnectionClosed),
            Ok(n) => pos += n,
            Err(nix::errno::Errno::EINTR | nix::errno::Errno::EAGAIN) => {}
            Err(e) => return Err(IpcError::Io(e.into())),
        }
    }
    Ok(())
}

/// Create a Unix socket pair suitable for passing file descriptors via SCM_RIGHTS.
///
/// Returns (parent_socket, child_socket) as OwnedFd.
/// The parent socket is used by the supervisor to send FDs, the child socket
/// is passed to the target service to receive FDs.
///
/// Works on all Unix platforms (FreeBSD, Linux, macOS).
pub fn socketpair_for_fd_passing() -> Result<(OwnedFd, OwnedFd)> {
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};

    let (sock1, sock2) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::empty(),
    )
    .map_err(|e| IpcError::Io(e.into()))?;

    fcntl(&sock1, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(|e| IpcError::Io(e.into()))?;
    fcntl(&sock2, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(|e| IpcError::Io(e.into()))?;

    Ok((sock1, sock2))
}

/// The number of a descriptor that answers no request: the listening socket
/// of vauban-web.
pub const NO_REQUEST: u64 = 0;

/// Send a file descriptor over a Unix socket using SCM_RIGHTS, with the number
/// of the request it answers.
///
/// A descriptor has no name of its own. The number is what tells the one of a
/// session from the one of the session before, whose receipt failed or which
/// nobody waited for any more: a session never gets the connection, or the
/// recording file, of another one.
///
/// SCM_RIGHTS is POSIX and works on FreeBSD, Linux, and macOS.
/// Used to pass pre-opened file descriptors to sandboxed child processes.
pub fn send_fd(socket_fd: RawFd, fd_to_send: RawFd, request_id: u64) -> Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};

    let number = request_id.to_le_bytes();
    let iov = [io::IoSlice::new(&number)];
    let fds = [fd_to_send];
    let cmsg = [ControlMessage::ScmRights(&fds)];

    sendmsg::<()>(socket_fd, &iov, &cmsg, MsgFlags::empty(), None)
        .map_err(|e| IpcError::Io(e.into()))?;

    Ok(())
}

/// [`send_fd`] that never waits: a reader that takes nothing any more is an
/// error, not a caller stopped with it. The socket itself stops waiting from
/// then on: macOS does not read `MSG_DONTWAIT` on a send.
pub fn send_fd_now(socket_fd: RawFd, fd_to_send: RawFd, request_id: u64) -> Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    // SAFETY: the caller owns `socket_fd` for the length of this call.
    let socket = unsafe { BorrowedFd::borrow_raw(socket_fd) };
    let flags = fcntl(socket, FcntlArg::F_GETFL).map_err(|e| IpcError::Io(e.into()))?;
    let flags = OFlag::from_bits_retain(flags) | OFlag::O_NONBLOCK;
    fcntl(socket, FcntlArg::F_SETFL(flags)).map_err(|e| IpcError::Io(e.into()))?;
    send_fd(socket_fd, fd_to_send, request_id)
}

/// Receive a file descriptor over a Unix socket using SCM_RIGHTS, whatever
/// request it answers.
///
/// Blocks until a file descriptor is available on the socket.
pub fn recv_fd(socket_fd: RawFd) -> Result<OwnedFd> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};

    let mut buf = [0u8; size_of::<u64>()];
    let mut iov = [io::IoSliceMut::new(&mut buf)];
    let mut cmsg_buf = nix::cmsg_space!([RawFd; 1]);

    let msg = recvmsg::<()>(socket_fd, &mut iov, Some(&mut cmsg_buf), MsgFlags::empty())
        .map_err(|e| IpcError::Io(e.into()))?;

    if msg.bytes == 0 {
        return Err(IpcError::ConnectionClosed);
    }

    let cmsgs_iter = msg.cmsgs().map_err(|e| IpcError::Io(e.into()))?;

    for cmsg in cmsgs_iter {
        if let ControlMessageOwned::ScmRights(fds) = cmsg
            && let Some(&fd) = fds.first()
        {
            // SAFETY: The fd was just received via SCM_RIGHTS and is valid.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }

    Err(IpcError::InvalidHeader)
}

/// The number of the next descriptor that waits, which stays there.
fn next_fd_number(socket_fd: RawFd) -> Result<u64> {
    use nix::sys::socket::{MsgFlags, recv};
    let mut number = [0u8; size_of::<u64>()];
    let read = recv(socket_fd, &mut number, MsgFlags::MSG_PEEK);
    match read.map_err(|e| IpcError::Io(e.into()))? {
        0 => Err(IpcError::ConnectionClosed),
        n if n == number.len() => Ok(u64::from_le_bytes(number)),
        _ => Err(IpcError::InvalidHeader),
    }
}

/// Take the next descriptor, whose number is `request_id`. Received without
/// one (no number is free in this process), or not at all, it leaves the
/// queue: it must not stand before the next ones.
fn take_fd(socket_fd: RawFd, request_id: u64) -> Result<OwnedFd> {
    use nix::sys::socket::{MsgFlags, recv};
    recv_fd(socket_fd).inspect_err(|_| {
        let waits = |r: Result<Vec<usize>>| r.is_ok_and(|ready| !ready.is_empty());
        if waits(poll_readable(&[socket_fd], 0))
            && next_fd_number(socket_fd).is_ok_and(|n| n == request_id)
        {
            let mut number = [0u8; size_of::<u64>()];
            let _ = recv(socket_fd, &mut number, MsgFlags::empty());
        }
    })
}

/// The descriptor that answers `request_id`, for a service that reads every
/// answer of the supervisor in turn: the descriptors come in the order of the
/// answers. `WouldBlock`: none is there. `NotFound`: the next one is of a
/// later answer, so this one was lost; it stays for its own.
pub fn next_fd_of(socket_fd: RawFd, request_id: u64) -> Result<OwnedFd> {
    if poll_readable(&[socket_fd], 0)?.is_empty() {
        return Err(IpcError::Io(io::ErrorKind::WouldBlock.into()));
    }
    if next_fd_number(socket_fd)? != request_id {
        return Err(IpcError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "the descriptor of this request did not come",
        )));
    }
    take_fd(socket_fd, request_id)
}

/// The descriptor that answers `request_id`, for a service with one request at
/// a time: any other belongs to a request it gave up, and is closed. Never
/// waits past `until`.
pub fn only_fd_of(socket_fd: RawFd, request_id: u64, until: Instant) -> Result<OwnedFd> {
    // SAFETY: the caller owns `socket_fd` for the length of this call.
    let socket = unsafe { BorrowedFd::borrow_raw(socket_fd) };
    loop {
        ready(socket, PollFlags::POLLIN, Some(until))?;
        let number = next_fd_number(socket_fd)?;
        let taken = take_fd(socket_fd, number);
        if number == request_id {
            return taken;
        }
        tracing::warn!("a descriptor of a request given up is closed");
    }
}

/// Wait for readability on multiple file descriptors using poll(2).
///
/// Returns the indices of ready file descriptors. A negative one, as of a
/// peer that is gone, is skipped and never ready.
pub fn poll_readable(fds: &[RawFd], timeout_ms: i32) -> Result<Vec<usize>> {
    // Create PollFd structs for nix::poll
    // SAFETY: We borrow the fds for the duration of this function.
    let asked = || (0..).zip(fds).filter(|(_, fd)| **fd >= 0);
    let mut pollfds: Vec<PollFd> = asked()
        .map(|(_, &fd)| {
            let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
            PollFd::new(borrowed, PollFlags::POLLIN)
        })
        .collect();

    // Convert timeout
    let timeout = if timeout_ms < 0 {
        PollTimeout::NONE
    } else {
        PollTimeout::from(timeout_ms as u16)
    };

    match nix::poll::poll(&mut pollfds, timeout) {
        Ok(_) => {
            let ready: Vec<usize> = asked()
                .map(|(i, _)| i)
                .zip(&pollfds)
                .filter(|(_, pfd)| {
                    pfd.revents()
                        .map(|r| r.contains(PollFlags::POLLIN))
                        .unwrap_or(false)
                })
                .map(|(i, _)| i)
                .collect();
            Ok(ready)
        }
        Err(nix::errno::Errno::EINTR) => Ok(vec![]),
        Err(e) => Err(IpcError::Io(e.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::AccessRuleInfo;
    use crate::messages::{
        AccessResponse, AssetGroupInfo, ControlMessage, DEFAULT_IPC_PAGE_LIMIT, IpcPage,
        MAX_IPC_PAGE_LIMIT, Message, ServiceStats,
    };
    use std::os::fd::AsRawFd;

    fn pad(n: usize) -> String {
        "x".repeat(n)
    }

    /// Upper-bound style row (varchar-like lengths, many protocols) to stress bincode size.
    fn worst_case_access_rule_info() -> AccessRuleInfo {
        let rfc = "2025-01-01T12:00:00.000000000+00:00".to_string();
        AccessRuleInfo {
            uuid: pad(36),
            name: pad(100),
            description: Some(pad(2000)),
            user_group_id: i32::MAX,
            user_group_uuid: pad(36),
            user_group_name: pad(100),
            asset_group_id: i32::MAX,
            asset_group_uuid: pad(36),
            asset_group_name: pad(100),
            allowed_protocols: (0..24)
                .map(|i| format!("protocol-{i}-{}", pad(16)))
                .collect(),
            valid_from: Some(rfc.clone()),
            valid_until: Some(rfc.clone()),
            require_mfa: true,
            require_approval: true,
            max_session_duration: Some(i32::MAX),
            is_active: true,
            priority: i32::MAX,
            created_at: rfc.clone(),
            updated_at: rfc,
            mcp_allowed_tools: Some(vec!["echo".into()]),
            mcp_hitl_tools: Some(vec!["hitl".into()]),
            mcp_require_plan_tools: Some(vec!["plan".into()]),
            mcp_drift_iam: "suspend_group".into(),
        }
    }

    /// Typical DB varchar limits (no huge `Text`), similar to `AccessRuleInfo` from queries.
    fn access_rule_info_schema_bounded() -> AccessRuleInfo {
        let rfc = "2025-01-01T12:00:00.000000000+00:00".to_string();
        AccessRuleInfo {
            uuid: pad(36),
            name: pad(100),
            description: Some(pad(100)),
            user_group_id: 1,
            user_group_uuid: pad(36),
            user_group_name: pad(100),
            asset_group_id: 2,
            asset_group_uuid: pad(36),
            asset_group_name: pad(100),
            allowed_protocols: (0..8).map(|i| format!("proto{i}-{}", pad(12))).collect(),
            valid_from: Some(rfc.clone()),
            valid_until: Some(rfc.clone()),
            require_mfa: false,
            require_approval: false,
            max_session_duration: Some(3600),
            is_active: true,
            priority: 0,
            created_at: rfc.clone(),
            updated_at: rfc,
            mcp_allowed_tools: None,
            mcp_hitl_tools: None,
            mcp_require_plan_tools: None,
            mcp_drift_iam: "suspend_group".into(),
        }
    }

    fn asset_group_info_schema_bounded() -> AssetGroupInfo {
        let rfc = "2025-01-01T12:00:00.000000000+00:00".to_string();
        AssetGroupInfo {
            id: 1,
            uuid: pad(36),
            name: pad(100),
            slug: pad(100),
            description: Some(pad(100)),
            color: "#112233".to_string(),
            icon: pad(50),
            created_at: rfc.clone(),
            updated_at: rfc,
            kind: pad(16),
        }
    }

    fn encode_message(msg: &Message) -> Vec<u8> {
        bincode::serde::encode_to_vec(msg, bincode::config::standard()).unwrap()
    }

    fn access_rule_page_size_bytes(count: usize) -> usize {
        let row = access_rule_info_schema_bounded();
        let msg = Message::AccessResponse {
            request_id: 1,
            response: AccessResponse::AccessRulePage(IpcPage {
                items: vec![row; count],
                has_more: false,
            }),
        };
        encode_message(&msg).len()
    }

    fn asset_group_page_size_bytes(count: usize) -> usize {
        let row = asset_group_info_schema_bounded();
        let msg = Message::AccessResponse {
            request_id: 1,
            response: AccessResponse::AssetGroupPage(IpcPage {
                items: vec![row; count],
                has_more: false,
            }),
        };
        encode_message(&msg).len()
    }

    /// Full default page of schema-sized `AccessRuleInfo` rows must fit in one IPC frame.
    #[test]
    fn test_access_rule_page_schema_bounded_default_limit_fits_max_message_size() {
        let n = DEFAULT_IPC_PAGE_LIMIT as usize;
        let len = access_rule_page_size_bytes(n);
        assert!(
            len <= MAX_MESSAGE_SIZE,
            "AccessRulePage x DEFAULT_IPC_PAGE_LIMIT (schema-bounded rows): {} bytes > MAX_MESSAGE_SIZE {}",
            len,
            MAX_MESSAGE_SIZE
        );
    }

    /// Large and small messages sent at once by several threads to a slow
    /// reader all arrive whole.
    #[test]
    fn battle_messages_sent_at_once_never_mix() {
        let (ours, theirs) = IpcChannel::pair().unwrap();
        let (senders, each) = (8_u64, 40_u64);
        std::thread::scope(|scope| {
            for sender in 0..senders {
                let ours = &ours;
                scope.spawn(move || {
                    for n in 0..each {
                        let size = if (sender + n) % 2 == 0 { 100_000 } else { 100 };
                        let response = crate::messages::AccessResponse::Error("x".repeat(size));
                        let request_id = sender * each + n;
                        ours.send(&Message::AccessResponse {
                            request_id,
                            response,
                        })
                        .unwrap();
                    }
                });
            }
            let mut seen = std::collections::HashSet::new();
            for _ in 0..senders * each {
                match theirs.recv() {
                    Ok(Message::AccessResponse { request_id, .. }) => {
                        assert!(seen.insert(request_id));
                    }
                    // Left to run, the senders would wait for ever.
                    other => {
                        eprintln!("mixed: {}", other.is_err());
                        std::process::exit(1);
                    }
                }
            }
            assert_eq!(seen.len() as u64, senders * each);
        });
    }

    fn ping(seq: u64) -> Message {
        Message::Control(ControlMessage::Ping { seq })
    }

    /// Bytes written by hand on the pipe `reader` reads.
    fn write_raw(writer: &IpcChannel, bytes: &[u8]) {
        write_all_fd(writer.write_fd(), bytes, None).unwrap();
    }

    fn frame(mark: u64, msg: &Message) -> Vec<u8> {
        let data = encode_message(msg);
        let mut bytes = (data.len() as u32).to_le_bytes().to_vec();
        bytes.extend(mark.to_le_bytes());
        bytes.extend(data);
        bytes.extend(mark.to_le_bytes());
        bytes
    }

    fn marked_pair(mark: u64) -> (IpcChannel, IpcChannel) {
        let (mut ours, mut theirs) = IpcChannel::pair().unwrap();
        (ours.mark, theirs.mark) = (mark, mark);
        (ours, theirs)
    }

    /// The reader of a service that was killed had read the beginning of a
    /// message. Its end holds text a user chose, a whole message of its own:
    /// the next reader never takes it for one, nor anything after it.
    #[test]
    fn attack_the_end_of_a_cut_message_is_never_read_as_a_message() {
        let (ours, theirs) = marked_pair(0x5eed_1234_5eed_1234);
        // What a user can write, the mark of a pipe being unknown to them.
        let forged = frame(0, &ping(666));
        write_raw(&ours, &forged);
        ours.send(&ping(1)).unwrap();
        for _ in 0..3 {
            assert!(matches!(theirs.try_recv(), Err(IpcError::ConnectionClosed)));
        }
        assert!(matches!(theirs.recv(), Err(IpcError::ConnectionClosed)));
    }

    /// A writer killed in the middle of a message, then its successor: what
    /// is read is not half of one and half of the other.
    #[test]
    fn attack_two_halves_make_no_message() {
        let (ours, theirs) = marked_pair(0x1357_2468_1357_2468);
        let long = AccessResponse::Error("x".repeat(400));
        let whole = frame(
            ours.mark,
            &Message::AccessResponse {
                request_id: 7,
                response: long,
            },
        );
        write_raw(&ours, &whole[..200]);
        for seq in 0..40 {
            ours.send(&ping(seq)).unwrap();
        }
        assert!(matches!(theirs.try_recv(), Err(IpcError::ConnectionClosed)));
        assert!(matches!(theirs.try_recv(), Err(IpcError::ConnectionClosed)));
    }

    /// A message that began and never ends gives its reader back.
    #[test]
    fn a_message_never_finished_frees_its_reader() {
        let (ours, theirs) = marked_pair(3);
        write_raw(&ours, &frame(3, &ping(1))[..14]);
        let began = Instant::now();
        // Seen without the whole wait: the time of a message is a parameter
        // of the read, tested as it is.
        let mut rest = [0u8; 4];
        let mut head = [0u8; HEADER + 2];
        read_until(
            theirs.read_fd(),
            &mut head,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        let end = theirs.read_rest(&mut rest, Instant::now() + Duration::from_millis(50));
        assert!(matches!(end, Err(IpcError::ConnectionClosed)));
        assert!(began.elapsed() < Duration::from_secs(1));
        assert!(matches!(theirs.recv(), Err(IpcError::ConnectionClosed)));
    }

    /// A service that reads no more: what does not fit is refused in time,
    /// whole, and the channel serves again once it reads. Cut in the middle,
    /// the pipe is given up.
    #[test]
    fn limit_a_send_to_a_service_that_reads_no_more_ends() {
        let (mut ours, theirs) = marked_pair(9);
        ours.limit_sends(Duration::from_millis(30)).unwrap();
        let mut sent = 0;
        let refused = loop {
            match ours.send(&ping(sent)) {
                Ok(()) => sent += 1,
                Err(e) => break e,
            }
            assert!(sent < 100_000, "a pipe has an end");
        };
        if matches!(refused, IpcError::NotRead) {
            for seq in 0..sent {
                let Message::Control(ControlMessage::Ping { seq: read }) = theirs.recv().unwrap()
                else {
                    panic!("a ping")
                };
                assert_eq!(read, seq);
            }
            ours.send(&ping(1)).unwrap();
            assert!(theirs.recv().is_ok());
            // Full again: one wait, whatever is still to be said.
            while ours.send(&ping(2)).is_ok() {}
            let began = Instant::now();
            for _ in 0..1000 {
                assert!(matches!(ours.send(&ping(3)), Err(IpcError::NotRead)));
            }
            assert!(began.elapsed() < Duration::from_secs(5), "{began:?}");
            while theirs.try_recv().is_ok() {}
            ours.send(&ping(1)).unwrap();
            assert!(theirs.recv().is_ok());
        }
        let long = Message::AccessResponse {
            request_id: 1,
            response: AccessResponse::Error("x".repeat(200_000)),
        };
        assert!(matches!(ours.send(&long), Err(IpcError::ConnectionClosed)));
        assert!(matches!(
            ours.send(&ping(1)),
            Err(IpcError::ConnectionClosed)
        ));
    }

    proptest::proptest! {
        /// Whatever stands before a message, it is read as it was sent or
        /// not at all.
        #[test]
        fn prop_no_noise_makes_a_message(
            noise in proptest::collection::vec(proptest::num::u8::ANY, 1..300),
            mark in 1u64..,
        ) {
            let (ours, theirs) = marked_pair(mark);
            write_raw(&ours, &noise);
            drop(ours);
            proptest::prop_assert!(theirs.recv().is_err());
            proptest::prop_assert!(theirs.try_recv().is_err());
        }
    }

    /// Two files told apart by their size, and the sockets to pass them.
    fn files_to_pass() -> (OwnedFd, OwnedFd, Vec<std::fs::File>) {
        let (ours, theirs) = socketpair_for_fd_passing().unwrap();
        let files = (1..=3)
            .map(|size| {
                let file = tempfile::tempfile().unwrap();
                file.set_len(size).unwrap();
                file
            })
            .collect();
        (ours, theirs, files)
    }

    fn size_of_fd(fd: OwnedFd) -> u64 {
        std::fs::File::from(fd).metadata().unwrap().len()
    }

    /// The descriptor of one session is lost on its way: that session fails,
    /// and the next one gets its own, not the one before nor after.
    #[test]
    fn attack_a_lost_descriptor_never_shifts_the_next_ones() {
        let (ours, theirs, files) = files_to_pass();
        let (to, from) = (ours.as_raw_fd(), theirs.as_raw_fd());
        // The one of request 1 never left.
        send_fd(to, files[1].as_raw_fd(), 2).unwrap();
        send_fd_now(to, files[2].as_raw_fd(), 3).unwrap();
        let lost = next_fd_of(from, 1);
        assert!(matches!(lost, Err(IpcError::Io(e)) if e.kind() == io::ErrorKind::NotFound));
        assert_eq!(size_of_fd(next_fd_of(from, 2).unwrap()), 2);
        assert_eq!(size_of_fd(next_fd_of(from, 3).unwrap()), 3);
        let none = next_fd_of(from, 4);
        assert!(matches!(none, Err(IpcError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock));
    }

    /// The answer of a request given up comes late: the next request does not
    /// take its descriptor.
    #[test]
    fn attack_a_late_descriptor_is_closed_not_used() {
        let (ours, theirs, files) = files_to_pass();
        let (to, from) = (ours.as_raw_fd(), theirs.as_raw_fd());
        send_fd(to, files[0].as_raw_fd(), 1).unwrap();
        send_fd(to, files[1].as_raw_fd(), 2).unwrap();
        let soon = Instant::now() + Duration::from_millis(500);
        assert_eq!(size_of_fd(only_fd_of(from, 2, soon).unwrap()), 2);
        send_fd(to, files[2].as_raw_fd(), 3).unwrap();
        let soon = Instant::now() + Duration::from_millis(40);
        assert!(only_fd_of(from, 4, soon).is_err());
        drop(ours);
        let soon = Instant::now() + Duration::from_millis(500);
        assert!(matches!(
            only_fd_of(from, 5, soon),
            Err(IpcError::ConnectionClosed)
        ));
    }

    #[test]
    fn a_peer_that_is_gone_is_not_waited_for_again() {
        let (ours, theirs) = IpcChannel::pair().unwrap();
        theirs.send(&ping(1)).unwrap();
        assert_eq!(poll_readable(&[-1, ours.read_fd()], 0).unwrap(), [1]);
        assert!(poll_readable(&[-1], 0).unwrap().is_empty());
        drop(theirs);
        let _ = ours.try_recv();
        assert!(matches!(ours.try_recv(), Err(IpcError::ConnectionClosed)));
    }

    /// A page of rules whose MCP tools pass one message is cut short and
    /// says that more follows; read page after page, no rule is missing.
    #[test]
    fn limit_a_page_too_large_for_a_message_is_cut_short() {
        let items: Vec<String> = (0..60).map(|n| format!("{n:<10000}")).collect();
        let (mut read, mut pages) = (Vec::new(), 0);
        loop {
            let left = items[read.len()..].to_vec();
            let page = page_that_fits(left, false);
            assert!(encoded_len(&page) <= MAX_MESSAGE_SIZE - PAGE_MARGIN);
            read.extend(page.items);
            pages += 1;
            if !page.has_more {
                break;
            }
        }
        assert_eq!((read, pages), (items, 3));
        let one = page_that_fits(vec!["x".repeat(MAX_MESSAGE_SIZE)], false);
        assert_eq!(one.items.len(), 1, "never an empty page that ends a list");
        assert!(page_that_fits(vec![1], true).has_more);
    }

    /// Full default page of schema-sized `AssetGroupInfo` rows must fit in one IPC frame.
    #[test]
    fn test_asset_group_page_schema_bounded_default_limit_fits_max_message_size() {
        let n = DEFAULT_IPC_PAGE_LIMIT as usize;
        let len = asset_group_page_size_bytes(n);
        assert!(
            len <= MAX_MESSAGE_SIZE,
            "AssetGroupPage x DEFAULT_IPC_PAGE_LIMIT (schema-bounded rows): {} bytes > MAX_MESSAGE_SIZE {}",
            len,
            MAX_MESSAGE_SIZE
        );
    }

    /// Binary search: max rows (schema-bounded asset groups) that still fit in a single frame.
    #[test]
    fn test_asset_group_max_rows_per_ipc_frame_gte_default_page_limit() {
        let mut lo = 1usize;
        let mut hi = MAX_IPC_PAGE_LIMIT as usize;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if asset_group_page_size_bytes(mid) <= MAX_MESSAGE_SIZE {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        assert!(
            lo >= DEFAULT_IPC_PAGE_LIMIT as usize,
            "schema-bounded asset group rows fitting in one IPC frame ({lo}) should be >= DEFAULT_IPC_PAGE_LIMIT ({DEFAULT_IPC_PAGE_LIMIT})"
        );
    }

    /// Very large `Text` fields per row cannot fill a full page; cap is bounded by `MAX_MESSAGE_SIZE`.
    #[test]
    fn test_bincode_max_rows_heavy_access_rule_under_cap() {
        let row = worst_case_access_rule_info();
        let mut lo = 1usize;
        let mut hi = MAX_IPC_PAGE_LIMIT as usize;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            let msg = Message::AccessResponse {
                request_id: 1,
                response: AccessResponse::AccessRulePage(IpcPage {
                    items: vec![row.clone(); mid],
                    has_more: false,
                }),
            };
            if encode_message(&msg).len() <= MAX_MESSAGE_SIZE {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        assert!(
            lo >= 1,
            "expected at least one heavy AccessRuleInfo row to fit in MAX_MESSAGE_SIZE"
        );
        assert!(
            lo < DEFAULT_IPC_PAGE_LIMIT as usize,
            "sanity: heavy rows should not fit a full DEFAULT_IPC_PAGE_LIMIT page ({lo} < {DEFAULT_IPC_PAGE_LIMIT})"
        );
    }

    // ==================== IpcChannel Tests ====================

    #[test]
    fn test_ipc_channel_pair_creation() {
        let result = IpcChannel::pair();
        assert!(result.is_ok());
        let (parent, child) = result.unwrap();

        // Verify FDs are valid (non-negative)
        assert!(parent.read_fd() >= 0);
        assert!(parent.write_fd() >= 0);
        assert!(child.read_fd() >= 0);
        assert!(child.write_fd() >= 0);

        // FDs should be different
        assert_ne!(parent.read_fd(), parent.write_fd());
        assert_ne!(child.read_fd(), child.write_fd());
    }

    /// Helper: read the fd-flags (`F_GETFD`) of a raw fd.
    fn fd_flags(fd: RawFd) -> nix::fcntl::FdFlag {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        let bits = fcntl(borrowed, FcntlArg::F_GETFD).expect("F_GETFD");
        FdFlag::from_bits_truncate(bits)
    }

    /// Helper: read the status-flags (`F_GETFL`) of a raw fd.
    fn fl_flags(fd: RawFd) -> nix::fcntl::OFlag {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        let bits = fcntl(borrowed, FcntlArg::F_GETFL).expect("F_GETFL");
        OFlag::from_bits_truncate(bits)
    }

    /// INV-1: every one of the four pipe ends produced by `pair()` carries
    /// `FD_CLOEXEC` (fail-closed). A forked-and-exec'd child only keeps the
    /// ends the supervisor explicitly re-enables.
    #[test]
    fn pair_sets_cloexec_on_all_four_ends() {
        use nix::fcntl::FdFlag;
        let (parent, child) = IpcChannel::pair().unwrap();

        for fd in [
            parent.read_fd(),
            parent.write_fd(),
            child.read_fd(),
            child.write_fd(),
        ] {
            assert!(
                fd_flags(fd).contains(FdFlag::FD_CLOEXEC),
                "fd {fd} must carry FD_CLOEXEC (INV-1)"
            );
        }
    }

    /// Regression on the F_SETFL/F_SETFD coupling: setting `O_NONBLOCK` on the
    /// read ends (status flags) must NOT clear `FD_CLOEXEC` (fd flags). Both
    /// hold simultaneously.
    #[test]
    fn pair_preserves_nonblock_on_read_ends() {
        use nix::fcntl::{FdFlag, OFlag};
        let (parent, child) = IpcChannel::pair().unwrap();

        for fd in [parent.read_fd(), child.read_fd()] {
            assert!(
                fl_flags(fd).contains(OFlag::O_NONBLOCK),
                "read fd {fd} must be O_NONBLOCK (try_recv support)"
            );
            assert!(
                fd_flags(fd).contains(FdFlag::FD_CLOEXEC),
                "read fd {fd} must keep FD_CLOEXEC after F_SETFL(O_NONBLOCK)"
            );
        }
    }

    /// INV-2 mechanics: `clear_cloexec` removes `FD_CLOEXEC` so the fd becomes
    /// inheritable across `execv`.
    #[test]
    fn clear_cloexec_makes_fd_inheritable() {
        use nix::fcntl::FdFlag;
        let (parent, _child) = IpcChannel::pair().unwrap();
        let fd = parent.read_fd();

        assert!(fd_flags(fd).contains(FdFlag::FD_CLOEXEC));
        clear_cloexec(fd).expect("clear_cloexec");
        assert!(
            !fd_flags(fd).contains(FdFlag::FD_CLOEXEC),
            "clear_cloexec must remove FD_CLOEXEC"
        );
    }

    #[test]
    fn test_ipc_channel_send_recv_ping() {
        let (parent, child) = IpcChannel::pair().unwrap();

        // Parent sends Ping
        let ping = Message::Control(ControlMessage::Ping { seq: 42 });
        parent.send(&ping).unwrap();

        // Child receives Ping
        let received: Message = child.recv().unwrap();
        if let Message::Control(ControlMessage::Ping { seq }) = received {
            assert_eq!(seq, 42);
        } else {
            panic!("Expected Ping message");
        }
    }

    #[test]
    fn test_ipc_channel_send_recv_pong() {
        let (parent, child) = IpcChannel::pair().unwrap();

        // Child sends Pong
        let stats = ServiceStats {
            uptime_secs: 100,
            requests_processed: 500,
            requests_failed: 2,
            active_connections: 5,
            pending_requests: 1,
            recording_ack_timeouts: 0,
            recording_ack_dropped: 0,
            recording_try_send_full: 0,
            recording_ack_wait_ms_max: 0,
            audit_events_dropped: 0,
        };
        let pong = Message::Control(ControlMessage::Pong { seq: 42, stats });
        child.send(&pong).unwrap();

        // Parent receives Pong
        let received: Message = parent.recv().unwrap();
        if let Message::Control(ControlMessage::Pong { seq, stats }) = received {
            assert_eq!(seq, 42);
            assert_eq!(stats.uptime_secs, 100);
            assert_eq!(stats.requests_processed, 500);
        } else {
            panic!("Expected Pong message");
        }
    }

    #[test]
    fn test_ipc_channel_bidirectional() {
        let (parent, child) = IpcChannel::pair().unwrap();

        // Parent -> Child
        let msg1 = Message::Control(ControlMessage::Ping { seq: 1 });
        parent.send(&msg1).unwrap();
        let recv1: Message = child.recv().unwrap();
        assert!(matches!(
            recv1,
            Message::Control(ControlMessage::Ping { seq: 1 })
        ));

        // Child -> Parent
        let msg2 = Message::Control(ControlMessage::Pong {
            seq: 1,
            stats: ServiceStats::default(),
        });
        child.send(&msg2).unwrap();
        let recv2: Message = parent.recv().unwrap();
        assert!(matches!(
            recv2,
            Message::Control(ControlMessage::Pong { seq: 1, .. })
        ));
    }

    #[test]
    fn test_ipc_channel_multiple_messages() {
        let (parent, child) = IpcChannel::pair().unwrap();

        // Send multiple messages
        for i in 0..10 {
            let msg = Message::Control(ControlMessage::Ping { seq: i });
            parent.send(&msg).unwrap();
        }

        // Receive all messages
        for i in 0..10 {
            let received: Message = child.recv().unwrap();
            if let Message::Control(ControlMessage::Ping { seq }) = received {
                assert_eq!(seq, i);
            } else {
                panic!("Expected Ping message");
            }
        }
    }

    #[test]
    fn test_ipc_channel_large_message() {
        let (parent, child) = IpcChannel::pair().unwrap();

        // Create a message with large data (just under MAX_MESSAGE_SIZE)
        let large_data = vec![0xAB; 8000];
        let msg = Message::SessionRecordingChunk {
            session_id: "test".to_string(),
            sequence: 1,
            data: large_data.clone(),
        };

        parent.send(&msg).unwrap();
        let received: Message = child.recv().unwrap();

        if let Message::SessionRecordingChunk { data, .. } = received {
            assert_eq!(data.len(), 8000);
            assert_eq!(data[0], 0xAB);
        } else {
            panic!("Expected SessionRecordingChunk");
        }
    }

    // ==================== IpcError Tests ====================

    #[test]
    fn test_ipc_error_display() {
        let err = IpcError::MessageTooLarge { size: 20000 };
        let msg = format!("{}", err);
        assert!(msg.contains("20000"));
        assert!(msg.contains("262144")); // MAX_MESSAGE_SIZE
    }

    #[test]
    fn test_ipc_error_connection_closed() {
        let err = IpcError::ConnectionClosed;
        let msg = format!("{}", err);
        assert!(msg.contains("closed"));
    }

    #[test]
    fn test_ipc_error_invalid_header() {
        let err = IpcError::InvalidHeader;
        let msg = format!("{}", err);
        assert!(msg.contains("header"));
    }

    // ==================== poll_readable Tests ====================

    #[test]
    fn test_poll_readable_timeout() {
        let (parent, _child) = IpcChannel::pair().unwrap();

        // Poll with short timeout, nothing to read
        let result = poll_readable(&[parent.read_fd()], 10);
        assert!(result.is_ok());
        let ready = result.unwrap();
        assert!(ready.is_empty()); // Timeout, nothing ready
    }

    #[test]
    fn test_poll_readable_with_data() {
        let (parent, child) = IpcChannel::pair().unwrap();

        // Send data
        let msg = Message::Control(ControlMessage::Ping { seq: 1 });
        parent.send(&msg).unwrap();

        // Poll should indicate data available
        let result = poll_readable(&[child.read_fd()], 1000);
        assert!(result.is_ok());
        let ready = result.unwrap();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0], 0);
    }

    #[test]
    fn test_poll_readable_multiple_fds() {
        let (parent1, child1) = IpcChannel::pair().unwrap();
        let (parent2, child2) = IpcChannel::pair().unwrap();

        // Send data only to channel 2
        let msg = Message::Control(ControlMessage::Ping { seq: 2 });
        parent2.send(&msg).unwrap();

        // Poll both
        let fds = [child1.read_fd(), child2.read_fd()];
        let result = poll_readable(&fds, 100);
        assert!(result.is_ok());
        let ready = result.unwrap();

        // Only channel 2 (index 1) should be ready
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0], 1);

        // Prevent unused warning
        drop(parent1);
    }

    #[test]
    fn test_poll_readable_empty_fds() {
        let result = poll_readable(&[], 10);
        assert!(result.is_ok());
        let ready = result.unwrap();
        assert!(ready.is_empty());
    }

    // ==================== Edge Cases ====================

    #[test]
    fn test_ipc_channel_drop_closes_fds() {
        let (parent, child) = IpcChannel::pair().unwrap();
        let parent_read_fd = parent.read_fd();
        let child_write_fd = child.write_fd();

        // Drop child channel
        drop(child);

        // Parent should still be usable until it tries to recv from closed pipe
        // Just verify we got valid FDs before drop
        assert!(parent_read_fd >= 0);
        assert!(child_write_fd >= 0);

        drop(parent);
    }

    #[test]
    fn test_max_message_size_constant() {
        assert_eq!(MAX_MESSAGE_SIZE, 256 * 1024);
    }

    /// A reader that takes nothing any more, its end still open, stops no
    /// sender: past what the socket holds, the send is an error at once.
    #[test]
    fn limit_a_descriptor_nobody_takes_is_never_waited_for() {
        let (ours, _theirs) = socketpair_for_fd_passing().unwrap();
        let sent = std::fs::File::open("/dev/null").unwrap();
        let taken = (0..10_000)
            .take_while(|_| send_fd_now(ours.as_raw_fd(), sent.as_raw_fd(), 1).is_ok())
            .count();
        assert!((1..10_000).contains(&taken), "{taken}");
    }

    #[test]
    fn test_socketpair_for_fd_passing() {
        let result = socketpair_for_fd_passing();
        assert!(result.is_ok());
        let (sock1, sock2) = result.unwrap();

        // Both sockets should have valid FDs
        assert!(sock1.as_raw_fd() >= 0);
        assert!(sock2.as_raw_fd() >= 0);
        assert_ne!(sock1.as_raw_fd(), sock2.as_raw_fd());
    }

    // ==================== Integration-style Tests ====================

    #[test]
    fn test_ping_pong_cycle() {
        let (supervisor, service) = IpcChannel::pair().unwrap();

        // Supervisor sends Ping
        let ping = Message::Control(ControlMessage::Ping { seq: 100 });
        supervisor.send(&ping).unwrap();

        // Service receives and responds with Pong
        let received: Message = service.recv().unwrap();
        if let Message::Control(ControlMessage::Ping { seq }) = received {
            let stats = ServiceStats {
                uptime_secs: 60,
                requests_processed: 42,
                requests_failed: 0,
                active_connections: 1,
                pending_requests: 0,
                recording_ack_timeouts: 0,
                recording_ack_dropped: 0,
                recording_try_send_full: 0,
                recording_ack_wait_ms_max: 0,
                audit_events_dropped: 0,
            };
            let pong = Message::Control(ControlMessage::Pong { seq, stats });
            service.send(&pong).unwrap();
        }

        // Supervisor receives Pong
        let response: Message = supervisor.recv().unwrap();
        if let Message::Control(ControlMessage::Pong { seq, stats }) = response {
            assert_eq!(seq, 100);
            assert_eq!(stats.requests_processed, 42);
        } else {
            panic!("Expected Pong");
        }
    }

    #[test]
    fn test_auth_request_response_cycle() {
        use crate::messages::AuthResult;
        use std::net::{IpAddr, Ipv4Addr};

        let (web, auth) = IpcChannel::pair().unwrap();

        // Web sends auth request
        let request = Message::AuthRequest {
            request_id: 1,
            username: "alice".to_string(),
            credential: b"password123".to_vec(),
            source_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
        };
        web.send(&request).unwrap();

        // Auth receives and processes
        let received: Message = auth.recv().unwrap();
        if let Message::AuthRequest {
            request_id,
            username,
            ..
        } = received
        {
            assert_eq!(username, "alice");

            // Auth sends response
            let response = Message::AuthResponse {
                request_id,
                result: AuthResult::Success {
                    user_id: "user_alice".to_string(),
                    session_id: "sess123".to_string(),
                    roles: vec!["user".to_string()],
                },
            };
            auth.send(&response).unwrap();
        }

        // Web receives response
        let response: Message = web.recv().unwrap();
        if let Message::AuthResponse { result, .. } = response {
            assert!(matches!(result, AuthResult::Success { .. }));
        } else {
            panic!("Expected AuthResponse");
        }
    }
}
