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

//! Async wrapper around [`shared::ipc::IpcChannel`] (tokio `AsyncFd`).
//!
//! Same pattern as `vauban-proxy-ssh::ipc::AsyncIpcChannel` — needed so
//! the vault decrypt client can await replies without blocking the
//! web IPC poll loop.

use shared::ipc::IpcChannel;
use shared::messages::Message;
use std::io;
use std::os::unix::io::RawFd;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

pub struct AsyncIpcChannel {
    // First: dropped before the channel that owns the descriptor.
    read_async_fd: AsyncFd<RawFd>,
    inner: IpcChannel,
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("IPC connection closed")]
    ConnectionClosed,
    #[error("IPC receive failed: {0}")]
    ReceiveFailed(String),
    #[error("IPC send failed: {0}")]
    SendFailed(String),
}

impl AsyncIpcChannel {
    pub fn new(channel: IpcChannel) -> io::Result<Self> {
        let read_fd = channel.read_fd();
        set_nonblocking(read_fd)?;
        // SAFETY: `read_fd` is the read end owned by `channel`. `RawFd::as_raw_fd`
        // returns that same integer for the whole `AsyncFd` lifetime, and this
        // field is dropped before `inner`, so the descriptor stays open.
        let read_async_fd = unsafe { AsyncFd::register(read_fd)? };
        Ok(Self {
            inner: channel,
            read_async_fd,
        })
    }

    pub fn send(&self, msg: &Message) -> Result<(), IpcError> {
        self.inner
            .send(msg)
            .map_err(|e| IpcError::SendFailed(e.to_string()))
    }

    pub async fn recv(&self) -> Result<Message, IpcError> {
        loop {
            let mut guard = self
                .read_async_fd
                .ready(Interest::READABLE)
                .await
                .map_err(|e| IpcError::ReceiveFailed(e.to_string()))?;

            match self.inner.try_recv() {
                Ok(msg) => return Ok(msg),
                Err(shared::ipc::IpcError::Io(ref e)) if e.kind() == io::ErrorKind::WouldBlock => {
                    guard.clear_ready();
                    continue;
                }
                Err(shared::ipc::IpcError::ConnectionClosed) => {
                    return Err(IpcError::ConnectionClosed);
                }
                Err(e) => {
                    return Err(IpcError::ReceiveFailed(e.to_string()));
                }
            }
        }
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    use libc::{F_GETFL, F_SETFL, O_NONBLOCK, fcntl};
    // SAFETY: fcntl on a valid pipe fd owned by this process.
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same descriptor, its flags just read.
    let set = unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) };
    (set >= 0)
        .then_some(())
        .ok_or_else(io::Error::last_os_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A descriptor that is not open is refused before it is registered
    /// with the reactor: the error is the OS's, never a silent success.
    #[test]
    fn a_closed_descriptor_is_refused() {
        let (r, w) = std::io::pipe().unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&r);
        set_nonblocking(fd).unwrap();
        // SAFETY: plain flag read on the pipe this test owns.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_ne!(flags & libc::O_NONBLOCK, 0, "the read end no longer blocks");
        drop((r, w));
        let err = set_nonblocking(-1).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }
}
